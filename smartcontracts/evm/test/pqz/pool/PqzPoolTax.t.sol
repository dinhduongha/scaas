// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {Vm} from "forge-std/Vm.sol";
import {PqzPoolTaxFixture} from "./PqzPoolTaxFixture.sol";
import {PQZ_UID} from "../helpers/PqzRegistryBase.sol";
import {nid} from "../../helpers/Ids.sol";
import {IMetaTx} from "../../../src/metatx/IMetaTx.sol";
import {noVerdict} from "../helpers/PqzVerdicts.sol";
import {PqzOrigin} from "../helpers/PqzOrigin.sol";
import {GovernanceBits} from "../../../src/governance/GovernanceBits.sol";
import {IAdmin} from "../../../src/governance/IAdmin.sol";
import {IGovernance} from "../../../src/governance/IGovernance.sol";
import {MetaTxLib} from "../../../src/common/MetaTxLib.sol";
import {IOpenFactory} from "../../../src/factory/IOpenFactory.sol";
import {IUARegistry} from "../../../src/ua/IUARegistry.sol";
import {IUALedger} from "../../../src/metatx/IUALedger.sol";
import {PqzCore} from "../../../src/pqz/PqzCore.sol";
import {PqzCt} from "../../../src/pqz/PqzCt.sol";
import {PqzSet} from "../../../src/pqz/PqzSet.sol";
import {IPqzToken} from "../../../src/pqz/IPqzToken.sol";
import {IPqzTaxedPayment} from "../../../src/pqz/IPqzTaxedPayment.sol";
import {IPqzPool} from "../../../src/pqz/pool/IPqzPool.sol";
import {IPqzPoolTax} from "../../../src/pqz/pool/IPqzPoolTax.sol";
import {PqzPoolStore} from "../../../src/pqz/pool/PqzPoolStore.sol";
import {
    POOL_SINK,
    PoolNotCanonical,
    PqzPoolDigest,
    PqzPoolOutput,
    PqzPoolPayWithTax,
    PqzPoolSpendRecord,
    PqzPoolTyped,
    PqzPoolWithdrawStepB
} from "../../../src/pqz/pool/PqzPoolTypes.sol";
import {IConfidentialTax, IRegulatedToken} from "../../../src/regulated/IRegulatedToken.sol";
import {IComplianceRegistry} from "../../../src/regulated/IComplianceRegistry.sol";
import {INormalPqzRegulatedTokenAbi} from "../../../src/regulated/NormalPqzRegulatedToken.sol";
import {IWrappedPqzRegulatedTokenAbi} from "../../../src/regulated/WrappedPqzRegulatedToken.sol";

/// @notice The pool's taxed payment (spec 2026-12-22-pqz-pool-taxed-payment.md PPX-0014, PPX-0021, PPX-0040 to PPX-0046) on
///         kinds 12 and 13: every form lands with its statement and its bytes in state, and every refusal beside the same call
///         landing. UNAUDITED.
abstract contract PqzPoolTaxBase is PqzPoolTaxFixture {
    // ------------------------------------------------------------------ landing, on every form (PPX-0014, 0043, 0044, 0045)

    /// Both fee forms with and without `feeB`, each with every choice of envelopes or of the reference: the statement view
    /// equals the bytes built here, the precompile (or the verdict) takes exactly them, and every object is in state.
    function _everyForm(bool s, bool a_, uint256 from) internal {
        for (uint256 i = from; i < from + (s ? 4 : 8); ++i) {
            bool f = i & 1 != 0;
            _stepA(i, f ? 0 : FEEB);
            Pay memory p = _pp(s, f, a_, i);
            if (s && i & 2 != 0) p.o.sealedRef = _blob(77, 80);
            if (!s) _envs(p, i & 2 != 0, i & 4 != 0);
            bytes memory st = _stRef(p, a_ ? aud : bytes32(0));
            assertEq(_ptax().poolPayWithTaxStatement(p.b, p.o), st, "the statement");
            _mockOp(17, 0);
            vm.mockCall(PQZ, abi.encodePacked(uint8(17), uint32(st.length), st, PROOF), abi.encode(uint256(1)));
            _landChecked(p, f ? 0 : FEEB);
        }
        assertEq(tok.balanceOf(MetaTxLib.SHIELD_POOL), tok.totalShielded() * SCALE, "conservation");
    }

    function _landChecked(Pay memory p, uint64 feeB) internal {
        uint256 total = tok.totalShielded();
        uint256 paid = tok.balanceOf(feeToA());
        IPqzToken.PqzSignedVerdict memory v =
            _verdictAt(_ptax().poolPayWithTaxStatement(p.b, p.o), _ptax().poolTaxPsid());
        vm.recordLogs();
        vm.prank(address(0xD00D)); // anyone, no relayer bound
        _ptax().mtxPoolPayWithTax(p.b, p.o, PROOF, v);
        Vm.Log[] memory logs = vm.getRecordedLogs();
        (address main, IPqzTaxedPayment.TaxedBlobView memory r) = _checkLandedP(p);
        assertEq(tok.totalShielded(), total - feeB, "feeB alone leaves");
        assertEq(tok.balanceOf(feeToA()), paid + feeB * SCALE);
        _noNumbers(_entry(p.b.nullifier));
        _creditLogs(p, logs);
        uint256 seen;
        for (uint256 i; i < logs.length; ++i) {
            if (logs[i].topics[0] != IPqzPoolTax.PoolPaidWithTax.selector) continue;
            ++seen;
            assertEq(logs[i].topics[1], bob);
            assertEq(logs[i].topics[2], carol);
            assertEq(
                logs[i].data,
                abi.encode(p.b.nullifier, p.b.feePayee, feeB, p.b.payId, p.b.taxClass, main, r.other),
                "no amount but feeB"
            );
        }
        assertEq(seen, 1);
    }

    /// PFS-0011 on op 17.
    function _noNumbers(bytes32 ref) private view {
        (,, IPqzTaxedPayment.TaxedLanding memory l) = _tax().taxedEntry(ref);
        assertEq(abi.encode(l), new bytes(160), "op 17: the words are in the blob, no number");
    }

    /// One `Credited` per leg in leg order: the leg's owner, its key version and the entry a disclosure names.
    function _creditLogs(Pay memory p, Vm.Log[] memory logs) internal view {
        bytes32[3] memory who = [bob, p.b.taxAccount, p.b.feePayee];
        uint256 n;
        for (uint256 i; i < logs.length; ++i) {
            if (logs[i].topics[0] != IPqzToken.Credited.selector) continue;
            assertEq(logs[i].topics[1], who[n]);
            assertEq(uint256(logs[i].topics[2]), tok.pqzAccount(who[n], _ver(who[n])).pendingCount - 1);
            assertEq(logs[i].data, abi.encode(_ver(who[n]), _entry(p.b.nullifier)), "the version and the entry");
            ++n;
        }
        assertEq(n, p.b.feePayee != 0 ? 3 : 2, "one credit per leg");
    }

    /// The blobs byte for byte, the record of each, one pending slot per leg, the built readers, the pool's records and log.
    function _checkLandedP(Pay memory p) internal returns (address main, IPqzTaxedPayment.TaxedBlobView memory v) {
        bytes32 ref = _entry(p.b.nullifier);
        bool a_ = p.o.vNetAuditor.length != 0;
        bool f = p.b.feePayee != 0;
        bool own = p.o.uFee.length != 0;
        (main, v,) = _tax().taxedEntry(ref);
        assertEq(_read(main), _mainRefP(p, bob), "the main blob");
        bytes memory r = _rRefP(p);
        _putPayee(r, p, bob);
        assertEq(tok.transferCiphertextHash(ref), keccak256(r), "R by the built reader");
        assertEq(tok.transferEntry(ref), r, "transferEntry");
        assertEq(abi.encode(v.part, v.pool, v.feeShared), abi.encode(1, true, f && !own));
        assertEq(abi.encode(v.auditorOn, v.feeLeg, v.taxClass), abi.encode(a_, f, p.b.taxClass));
        assertEq(v.opening, p.o.openingPayee.mlkemCt.length != 0);
        assertEq(
            abi.encode(v.envelope0, v.envelope1, v.sealedRef),
            abi.encode(p.o.envPayee.length != 0, p.o.envTax.length != 0, p.o.sealedRef.length != 0)
        );
        uint32 epoch = a_ ? _pool().poolStepA(p.b.nullifier).auditorEpoch : 0;
        assertEq(
            abi.encode(v.auditorUA, v.auditorEpoch), abi.encode(a_ ? aud : bytes32(0), epoch), "the auditor's epoch"
        );
        assertEq(v.other != address(0), own, "a fee blob for a group of its own only");
        uint256 leg = 32 + PqzCt.VP * (a_ ? 2 : 1);
        _slot(bob, main, 16, 16 + PqzCt.PKP);
        _slot(carol, main, 16, 16 + PqzCt.PKP + leg);
        if (f && !own) _slot(feeUA, main, 16, 16 + PqzCt.PKP + 2 * leg);
        PqzPoolDigest memory nf = p.b.nullifier;
        PqzOrigin.check(main, address(tok), _uid(), ref, 2, bytes32(nf.w0), nf.w1, true);
        PqzOrigin.word(main, address(tok), ref);
        if (own) PqzOrigin.check(v.other, address(tok), _uid(), ref, 2, bytes32(nf.w0), nf.w1, false);
        if (own) {
            assertEq(_read(v.other), _feeRefP(p), "the fee blob");
            _slot(feeUA, v.other, 0, PqzCt.PKP);
            IPqzTaxedPayment.TaxedBlobView memory b = _tax().taxedBlob(v.other);
            assertEq(abi.encode(b.part, b.pool, b.feeShared, b.other), abi.encode(2, true, false, main));
            assertEq(abi.encode(b.auditorOn, b.feeLeg, b.taxClass), abi.encode(a_, true, p.b.taxClass));
            assertEq(abi.encode(b.auditorUA, b.auditorEpoch), abi.encode(v.auditorUA, epoch), "the fee blob's epoch");
        }
        _discs(p, ref, f, own);
        _hashesFrom(main);
        if (own) _hashesFrom(v.other);
        assertEq(_pool().poolNullifier(p.b.nullifier).outBlob, main, "outBlob");
        assertEq(_pool().poolNullifier(p.b.nullifier).auditorEpoch, epoch, "the nullifier record's epoch");
        assertTrue(_pool().poolStepA(p.b.nullifier).consumed);
        (PqzPoolSpendRecord[] memory log, uint64 n) = _pool().poolSpends(0, 100);
        assertEq(log[n - 1].spendEvent, 6);
        assertEq(log[n - 1].key, keccak256(abi.encode(p.b.nullifier)));
    }

    /// CTR-PQZ-0083: from a payout blob's bytes alone, step A's and the taxed payment's proof hashes.
    function _hashesFrom(address blob) private view {
        bytes32[3] memory h = PqzOrigin.proofHashes(_read(blob), address(tok));
        assertEq(h[0], keccak256(PROOF), "step A's, from the blob");
        assertEq(h[1], keccak256(PROOF), "the taxed payment's, from the blob");
    }

    /// Disclosure of each leg by kind 0 on every token; on a registry-key token also by kind 1 and, of its auditor copy, by
    /// kind 2 at window 0, 1 and 2 (shared) or 0; on an opening token both are refused.
    function _discs(Pay memory p, bytes32 ref, bool f, bool own) internal {
        for (uint256 j; j < (f ? 3 : 2); ++j) {
            _discLeg(p, ref, j, own && j == 2);
        }
    }

    function _discLeg(Pay memory p, bytes32 ref, uint256 j, bool apart) internal {
        bytes32 who = [bob, carol, feeUA][j];
        bytes memory u = p.raw[apart ? 1 : 0];
        bytes memory body = bytes.concat(_keyOf(who), u, p.raw[2 + 2 * j]);
        _disc(ref, j, 0, 0, body, _ver(who));
        if (p.o.openingPayee.mlkemCt.length != 0) {
            for (uint8 kind = 1; kind < 3; ++kind) {
                vm.expectRevert(IPqzToken.OpUnsupported.selector);
                tok.disclosureStatement(ref, j, 5, kind, 0);
            }
            return;
        }
        _disc(ref, j, 1, 1, body, _ver(who));
        if (p.raw[3].length == 0) return;
        body = bytes.concat(_keyOf(aud), u, p.raw[3 + 2 * j]);
        _disc(ref, j, 2, 2 + 256 * (apart ? 0 : j), body, _ver(aud));
    }

    /// TP-1, PPX-0045: the event is in the published ABI of both kinds' faces, with the interface's own signature.
    function test_event_declaredOnBothFaces() public pure {
        bytes32 t = IPqzPoolTax.PoolPaidWithTax.selector;
        assertEq(INormalPqzRegulatedTokenAbi.PoolPaidWithTax.selector, t);
        assertEq(IWrappedPqzRegulatedTokenAbi.PoolPaidWithTax.selector, t);
    }

    function test_everyForm_precompile() public {
        assertEq(_ptax().poolTaxPsid(), PqzSet.PQZH_POOL_TAX_ID_MDS);
        _everyForm(false, true, 2);
    }

    function test_everyForm_noAuditor() public {
        (aMode, pMatrix) = (0, 1);
        _fresh("none");
        _everyForm(false, false, 2);
    }

    function test_everyForm_offchain() public {
        _useOffchain(false, "off");
        _everyForm(false, true, 2);
    }

    function test_everyForm_opening() public {
        pMatrix = 1;
        _useOffchain(true, "open");
        assertEq(_ptax().poolTaxPsid(), PqzSet.PQZH_POOL_TAX_ID_P2);
        _everyForm(true, true, 2);
        aMode = 0;
        _useOffchain(true, "open0");
        _everyForm(true, false, 2);
    }

    /// The set's committed op 17 statements of the forms this token can have: tag, id, length and the ciphertexts' place.
    function test_statementView_vectors() public {
        string memory file = string.concat(vm.projectRoot(), "/../vectors/pqz-pool/", PqzSet.NAME, "/stmts.json");
        string memory j = vm.readFile(file);
        for (uint256 i = 62; i < 68; ++i) {
            _vecRow(j, i);
        }
    }

    function _vecRow(string memory j, uint256 i) internal {
        uint256 snap = vm.snapshotState();
        bool a_ = i & 1 != 0;
        (bool f, bool own) = (i >= 64, i >= 66);
        // a set with `S_AUD < 3` has no audited shared form (65): the rows after it are one earlier
        string memory r = string.concat(".rows[", vm.toString(own && PqzSet.S_AUD < 3 ? i - 1 : i), "]");
        aMode = a_ ? 2 : 0;
        if (own) _useOffchain(true, "vec");
        else _fresh("vec");
        if (!(f && !own && a_ && PqzSet.S_AUD < 3)) {
            bytes memory st = vm.parseJsonBytes(j, string.concat(r, ".stmt"));
            Pay memory p = _pp(own, f, a_, 1);
            uint256 at = st.length;
            for (uint256 k = 8; k > 0; --k) {
                at -= p.raw[k - 1].length;
            }
            uint256 o = at;
            for (uint256 k; k < 8; ++k) {
                p.raw[k] = _slice(st, o, p.raw[k].length);
                o += p.raw[k].length;
            }
            _pack(p);
            bytes memory got = _ptax().poolPayWithTaxStatement(p.b, p.o);
            assertEq(got.length, vm.parseJsonUint(j, string.concat(r, ".stmtLen")), r);
            assertEq(_slice(got, 0, 64), _slice(st, 0, 64), "tag and id");
            assertEq(_slice(got, at, st.length - at), _slice(st, at, st.length - at), "the ciphertexts");
        }
        vm.revertToState(snap);
    }

    // ------------------------------------------------------------------ the proof and the verdict

    function test_proofRejected() public {
        _stepA(2, FEEB);
        Pay memory p = _pp(false, false, true, 2);
        _mockOp(17, 0);
        _refusedP(p, _err(IPqzToken.ProofRejected.selector));
        _mockOp(17, 1);
        _landP(p);
        _refusedP(p, _err(IPqzPool.PoolStepAConsumed.selector));
    }

    /// The verdict names the pool's tax id of the token's matrix: `poolPsid`, the other matrix's and the token's own refused.
    function _xverdict(bytes memory st, bytes32 psid, bytes memory proof)
        internal
        view
        returns (IPqzToken.PqzSignedVerdict memory)
    {
        IPqzToken.PqzVerdict memory v = _verdict(tok, st, proof);
        v.proofSystemId = psid;
        return _sign(tok, VKEY, v);
    }

    /// CTR-PQZ-0083: step A's hash stays in the nullifier's record and the taxed payment's goes into the step A record, each
    /// under its own view, on a `PRECOMPILE` token and on both `OFFCHAIN` ones; a `HASH` token takes it without the proof too.
    function test_proofHash_stepA_thenTaxed() public {
        bytes memory other = hex"0b5e";
        for (uint8 m; m < 3; ++m) {
            if (m != 0) {
                pCarry = m - 1;
                _useOffchain(false, bytes32(uint256(0xCB00) + m));
            }
            _stepA(1, 0);
            assertEq(_pool().poolStepA(_nf(1)).proofHash, 0, "none before");
            Pay memory p = _pp(false, false, true, 1);
            IPqzPoolTax x = _ptax();
            IPqzToken.PqzSignedVerdict memory v;
            if (m != 0) v = _xverdict(x.poolPayWithTaxStatement(p.b, p.o), x.poolTaxPsid(), other);
            if (m == 1) {
                vm.expectRevert(IPqzToken.PqzProofMissing.selector);
                x.mtxPoolPayWithTax(p.b, p.o, "", v);
            }
            for (uint256 i = m == 2 ? 0 : 1; i < 2; ++i) {
                uint256 snap = vm.snapshotState();
                x.mtxPoolPayWithTax(p.b, p.o, i == 0 ? bytes("") : other, v);
                assertEq(_pool().poolStepA(_nf(1)).proofHash, keccak256(other), "the taxed payment's");
                assertEq(_pool().poolNullifier(_nf(1)).proofHash, keccak256(PROOF), "step A's, unchanged");
                vm.revertToState(snap);
            }
        }
    }

    function test_verdict_idBound() public {
        _useOffchain(false, "verdict");
        _stepA(2, FEEB);
        Pay memory p = _pp(false, false, true, 2);
        bytes memory st = _ptax().poolPayWithTaxStatement(p.b, p.o);
        bytes32[3] memory no = [_pool().poolPsid(), PqzSet.PQZH_POOL_TAX_ID_P2, tok.proofSystemId()];
        for (uint256 i; i < 3; ++i) {
            IPqzToken.PqzSignedVerdict memory v = _signTax(st, no[i]);
            vm.expectRevert(abi.encodeWithSelector(IPqzToken.PqzVerdictMismatch.selector, uint8(2)));
            IPqzPoolTax(address(tok)).mtxPoolPayWithTax(p.b, p.o, PROOF, v);
        }
        IPqzToken.PqzSignedVerdict memory ok = _signTax(st, PqzSet.PQZH_POOL_TAX_ID_MDS);
        p.b.taxClass = 2; // every field of `b` is in `ctx`: a relayer changes none
        (p.b.taxRateLo, p.b.taxFloor, p.b.taxRateHi, p.b.taxCap) = (0, 5, 1_000_000, type(uint64).max);
        vm.expectRevert(abi.encodeWithSelector(IPqzToken.PqzVerdictMismatch.selector, uint8(3)));
        IPqzPoolTax(address(tok)).mtxPoolPayWithTax(p.b, p.o, PROOF, ok);
        _landP(p);
    }

    /// `ctx` is the bare `hashStruct`: its typehash, and another word for each field changed.
    function test_ctx_eachFieldBound() public view {
        assertEq(PqzPoolTyped.PAY_WITH_TAX_TYPEHASH, keccak256(bytes(PAY_TYPE)));
        assertEq(PqzPoolTyped.PAY_WITH_TAX_TYPEHASH, 0x09117dacd91bab767d3e52e6e1a4c59f4e726b8eade97610229bffab4358d346);
        Pay memory p = _pp(false, true, true, 2);
        bytes memory w = abi.encode(p.b);
        bytes32 at = _wordOf(_ptax().poolPayWithTaxStatement(p.b, p.o), 5);
        assertEq(at, vm.eip712HashStruct(PAY_TYPE, w));
        assertEq(at, PqzPoolTyped.ctxOfPayWithTax(p.b));
        for (uint256 i; i < w.length / 32; ++i) {
            // the salt is left-aligned; the last byte of every other word is a value byte
            uint256 k = 32 * i + (i == 4 ? 0 : 31);
            w[k] ^= 0x01;
            Pay memory x = _pp(false, true, true, 2);
            x.b = abi.decode(w, (PqzPoolPayWithTax));
            assertTrue(PqzPoolTyped.ctxOfPayWithTax(x.b) != at, vm.toString(i));
            assertEq(PqzPoolTyped.ctxOfPayWithTax(x.b), vm.eip712HashStruct(PAY_TYPE, w), vm.toString(i));
            w[k] ^= 0x01;
        }
    }

    // ------------------------------------------------------------------ the record (PPX-0042 steps 1 and 2)

    /// In the entry's order: another chain or token, expired, a digest that is no canonical one, no live class, no record,
    /// the relayer, the fee's rules; the same call lands after them; then neither form lands a second time.
    function test_record_refused() public {
        _stepA(2, FEEB);
        _stepA(3, 0);
        Pay memory p = _pp(false, false, true, 2);
        p.b.token = address(1);
        _refusedP(p, _err(IPqzPool.PoolTokenMismatch.selector));
        p.b.token = address(tok);
        p.b.validUntilBlock = uint64(block.number - 1);
        _refusedP(p, _err(IPqzPool.PoolExpired.selector));
        p.b.validUntilBlock = uint64(block.number);
        p.b.nullifier = _nf(9);
        _refusedP(p, _err(IPqzPool.PoolStepAUnknown.selector));
        p.b.nullifier = _nf(2);
        p.b.relayer = address(0xBEEF);
        _refusedP(p, _err(IPqzPool.PoolNotRelayer.selector));
        p.b.relayer = address(this);
        p.b.feeRecipient = 0;
        _refusedP(p, _err(IPqzPool.PoolFeeRecipient.selector));
        p.b.feeRecipient = feeTo;
        // a fee leg beside a public `feeB`
        Pay memory q = _pp(false, true, true, 2);
        _refusedP(q, _err(IPqzPool.PoolFieldForMode.selector));
        _landP(p);
        _refusedP(p, _err(IPqzPool.PoolStepAConsumed.selector));
        (PqzPoolWithdrawStepB memory b, PqzPoolOutput memory o) = _untaxed(2, true);
        _mockOp(11, 1);
        vm.expectRevert(IPqzPool.PoolStepAConsumed.selector);
        IPqzPool(address(tok)).mtxPoolWithdrawStepB(b, o, PROOF, noVerdict());
        (b, o) = _untaxed(3, true);
        _pool().mtxPoolWithdrawStepB(b, o, PROOF, noVerdict());
        q = _pp(false, true, true, 3);
        _refusedP(q, _err(IPqzPool.PoolStepAConsumed.selector));
    }

    /// PPX-0042's first refusals: of two checks a call breaks, the earlier one's name; the same payment lands with neither.
    function test_refusalOrder() public {
        _stepA(2, 0);
        uint256 snap = vm.snapshotState();
        Pay memory p = _pp(false, true, true, 2);
        p.b.payeeKeyVersion = 1;
        _refusedP(p, abi.encodeWithSelector(IPqzToken.StaleKeyVersion.selector, bob, uint64(1), uint64(0)));
        _retire(1);
        _refusedP(p, abi.encodeWithSelector(IConfidentialTax.ConfTaxClassRetired.selector, uint8(1)));
        _retire(2);
        bytes memory none = _err(IConfidentialTax.ConfTaxNotConfigured.selector);
        _refusedP(p, none);
        p.b.nullifier = _nf(9); // no record
        _refusedP(p, none);
        p.b.validUntilBlock = uint64(block.number - 1);
        _refusedP(p, _err(IPqzPool.PoolExpired.selector));
        vm.revertToState(snap);
        _landP(_pp(false, true, true, 2));
    }

    /// What no entry sequence records, step A having refused it, written here into the record: a `feeB` above the pool's
    /// `maxFee`, the epoch's auditor as the payee.
    function test_recordBackstops_refused() public {
        _stepA(2, FEEB);
        _stepA(3, 0);
        uint256 snap = vm.snapshotState();
        Pay memory p = _pp(false, false, true, 2);
        // `wMemo ‖ feeB ‖ auditorEpoch 0 ‖ consumed false`, from the low end
        uint256 w = uint64(bytes8("memo"));
        bytes memory q = abi.encodeCall(IPqzPool.poolStepA, (p.b.nullifier));
        _put(bytes32(w | uint256(FEEB) << 64), bytes32(w | uint256(101) << 64), q);
        assertEq(_pool().poolStepA(p.b.nullifier).feeB, 101);
        _refusedP(p, _err(IPqzPool.PoolFeeTooHigh.selector));
        _put(bytes32(w | uint256(101) << 64), bytes32(w | uint256(100) << 64), q);
        _landP(p);
        vm.revertToState(snap);
        p = _pp(false, false, true, 3);
        _put(bob, aud, abi.encodeCall(IPqzPool.poolStepA, (p.b.nullifier)));
        p.b.payeeKeyVersion = _ver(aud);
        _refusedP(p, _err(IPqzToken.AuditorAsParty.selector, aud));
        vm.revertToState(snap);
        _landP(_pp(false, false, true, 3));
    }

    /// A nullifier whose words are not canonical is refused as one, whatever record its bytes would name.
    function test_nullifier_canonical() public {
        _stepA(2, 0);
        Pay memory p = _pp(false, false, true, 2);
        p.b.nullifier.w0 = type(uint256).max;
        vm.expectRevert(PoolNotCanonical.selector);
        IPqzPoolTax(address(tok)).mtxPoolPayWithTax(p.b, p.o, PROOF, noVerdict());
    }

    /// PPX-0040, PPX-0021: open under `PAUSE`, and with feature 23 disabled while the class is live.
    function test_between_pause_featureDisabled() public {
        _stepA(2, 0);
        _pause();
        _disableTax();
        _landP(_pp(false, false, true, 2));
    }

    function _disableTax() internal {
        bytes32 c = _uid();
        vm.prank(ownerA);
        tok.disableFeature(GovernanceBits.TAX, c);
    }

    /// The class named is live, whatever the others; no live class closes the taxed form for good and never the untaxed one.
    function test_between_classRetired_lastClassRetired() public {
        _stepA(3, 0);
        _stepA(4, 0);
        Pay memory p = _pp(false, false, true, 3);
        p.b.taxClass = 3;
        _refusedP(p, abi.encodeWithSelector(IConfidentialTax.ConfTaxClassUnknown.selector, uint8(3)));
        p.b.taxClass = 1;
        _retire(1);
        _refusedP(p, abi.encodeWithSelector(IConfidentialTax.ConfTaxClassRetired.selector, uint8(1)));
        (p.b.taxClass, p.b.taxRateLo, p.b.taxFloor, p.b.taxRateHi, p.b.taxCap) = (2, 0, 5, 1_000_000, type(uint64).max);
        _landP(p);
        _retire(2);
        _disableTax();
        p = _pp(false, false, true, 4);
        _refusedP(p, _err(IConfidentialTax.ConfTaxNotConfigured.selector));
        (PqzPoolWithdrawStepB memory b, PqzPoolOutput memory o) = _untaxed(4, true);
        _mockOp(11, 1);
        _pool().mtxPoolWithdrawStepB(b, o, PROOF, noVerdict());
        assertTrue(_consumed(4));
    }

    /// PTX-0009 after the disable of feature 23: the holders of 34 and 33 still remap the seller and lower a floor, unannounced
    /// before it; each old proof is refused by its own name and a new one lands. The class setter stays closed.
    function test_between_featureDisabled_otherSettersOpen() public {
        _stepA(2, 0);
        _stepA(3, 0);
        _disableTax();
        bytes32 c = _uid();
        IConfidentialTax t = _t();
        Pay memory p = _pp(false, true, true, 2);
        vm.prank(minter34);
        t.setTaxAccountOf(bob, more[2], c);
        _refusedP(p, abi.encodeWithSelector(IConfidentialTax.TaxAccountMismatch.selector, more[2], carol));
        p.b.taxAccount = more[2];
        uint64 n = tok.pqzAccount(more[2], 0).pendingCount;
        address main = _mainOf(_landP(p));
        assertEq(tok.pqzAccount(more[2], 0).pendingCount, n + 1, "the remapped account credited");
        _slot(more[2], main, 16, 16 + PqzCt.PKP + 32 + 2 * PqzCt.VP);

        p = _pp(false, true, true, 3);
        p.b.taxAccount = more[2];
        vm.prank(minter34);
        t.setConfFeeFloors(9_000, 0, c);
        _refusedP(p, _err(IConfidentialTax.FeeFloorMismatch.selector));
        p.b.feeRateLo = 9_000;
        _landP(p);

        vm.prank(issuer);
        vm.expectRevert(abi.encodeWithSelector(IGovernance.FeatureNotSet.selector, GovernanceBits.TAX));
        t.setConfTaxClass(3, 1, 80_000, 0, false, 0, c);
        vm.prank(ownerA);
        tok.disableFeature(GovernanceBits.TAX_ACCOUNT, c);
        vm.prank(minter34);
        vm.expectRevert(abi.encodeWithSelector(IGovernance.FeatureNotSet.selector, GovernanceBits.TAX_ACCOUNT));
        t.setTaxAccountOf(bob, carol, c);
    }

    function _mainOf(bytes32 ref) internal view returns (address main) {
        (main,,) = _tax().taxedEntry(ref);
    }

    /// The untaxed step B of `seed` lands on a `PRECOMPILE` token.
    function _landUntaxed(uint256 seed) internal {
        (PqzPoolWithdrawStepB memory b, PqzPoolOutput memory o) = _untaxed(seed, true);
        _mockOp(11, 1);
        _pool().mtxPoolWithdrawStepB(b, o, PROOF, noVerdict());
        assertTrue(_consumed(seed));
    }

    function _addClass(uint8 id) internal {
        bytes32 c = _uid();
        vm.prank(issuer);
        _t().setConfTaxClass(id, 1, 80_000, 0, false, 0, c);
    }

    /// Feature 23 set throughout: with every class id used and none live no class can be added again, so the taxed form is
    /// closed for good and the untaxed one is not; with one id left the holder opens it again.
    function test_between_allClassIdsUsed_taxedClosed() public {
        _stepA(2, 0);
        for (uint8 id = 3; id <= 15; ++id) {
            _addClass(id);
        }
        for (uint8 id = 1; id <= 15; ++id) {
            _retire(id);
        }
        Pay memory p = _pp(false, false, true, 2);
        _refusedP(p, _err(IConfidentialTax.ConfTaxNotConfigured.selector));
        uint256 snap = vm.snapshotState();
        p.b.taxClass = 16; // the control: fifteen ids used, the sixteenth added
        _addClass(16);
        _landP(p);
        vm.revertToState(snap);

        _addClass(16);
        _retire(16);
        IConfidentialTax t = _t();
        bytes32 c = _uid();
        for (uint8 id = 1; id <= 17; ++id) {
            bytes4 e = id == 17
                ? IConfidentialTax.ConfTaxClassUnknown.selector
                : IConfidentialTax.ConfTaxClassRetired.selector;
            vm.prank(issuer);
            vm.expectRevert(abi.encodeWithSelector(e, id));
            t.setConfTaxClass(id, 1, 80_000, 0, false, 0, c);
        }
        _refusedP(p, _err(IConfidentialTax.ConfTaxNotConfigured.selector));
        _landUntaxed(2);
    }

    /// Every grant of the token revoked by its administrator, who then gives up the office.
    function _renounce() internal {
        bytes32 c = _uid();
        bytes32[4] memory who = [nid(issuer), nid(compliance), nid(minter34), nid(address(this))];
        vm.startPrank(ownerA);
        for (uint8 bit; bit < 64; ++bit) {
            for (uint256 i; i < 4; ++i) {
                if (tok.hasRole(bit, who[i])) tok.revokeRole(bit, who[i], c);
            }
        }
        tok.renounceAdmin(c);
        vm.stopPrank();
    }

    /// Feature 23 set, no class live, no holder of 23 and no administrator to name one: the class setter is refused for every
    /// caller and the taxed form stays closed; with the administrator kept, a holder it grants opens it again.
    function test_between_noHolderNoAdmin_taxedClosed() public {
        _stepA(2, 0);
        _retire(1);
        _retire(2);
        bytes32 c = _uid();
        vm.prank(ownerA);
        tok.revokeRole(GovernanceBits.TAX, nid(issuer), c);
        Pay memory p = _pp(false, false, true, 2);
        _refusedP(p, _err(IConfidentialTax.ConfTaxNotConfigured.selector));
        uint256 snap = vm.snapshotState();
        address next = address(0x4E3);
        vm.prank(ownerA);
        tok.grantRole(GovernanceBits.TAX, nid(next), c);
        vm.prank(next);
        _t().setConfTaxClass(3, 1, 80_000, 0, false, 0, c);
        p.b.taxClass = 3;
        _landP(p);
        vm.revertToState(snap);

        _renounce();
        assertEq(tok.admin(), 0);
        assertTrue(tok.features() & (uint256(1) << GovernanceBits.TAX) != 0);
        IConfidentialTax t = _t();
        address[6] memory who = [issuer, compliance, ownerA, minter34, address(this), next];
        for (uint256 i; i < 6; ++i) {
            vm.prank(who[i]);
            vm.expectRevert(abi.encodeWithSelector(IGovernance.MissingRole.selector, GovernanceBits.TAX, nid(who[i])));
            t.setConfTaxClass(3, 1, 80_000, 0, false, 0, c);
        }
        _refusedP(p, _err(IConfidentialTax.ConfTaxNotConfigured.selector));
        _landUntaxed(2);
    }

    /// Both step B forms of obligation 2 under verdicts of `key`, each in a state of its own: refused with `err`, the
    /// obligation kept, or landed where `err` is empty.
    function _bothForms(uint256 key, bytes memory err) internal {
        uint256 snap = vm.snapshotState();
        (PqzPoolWithdrawStepB memory b, PqzPoolOutput memory o) = _untaxed(2, true);
        Pay memory p = _pp(false, false, true, 2);
        IPqzToken.PqzSignedVerdict[2] memory v = [
            _signBy(key, _ptax().poolPayWithTaxStatement(p.b, p.o), _ptax().poolTaxPsid()),
            _signBy(key, _pool().poolStepBStatement(b, o), _pool().poolPsid())
        ];
        for (uint256 i; i < 2; ++i) {
            (bool ok, bytes memory ret) = address(tok)
                .call(
                    i == 0
                        ? abi.encodeCall(IPqzPoolTax.mtxPoolPayWithTax, (p.b, p.o, PROOF, v[0]))
                        : abi.encodeCall(IPqzPool.mtxPoolWithdrawStepB, (b, o, PROOF, v[1]))
                );
            assertEq(ok, err.length == 0, i == 0 ? "the taxed form" : "the untaxed form");
            assertEq(ret, err);
            assertEq(_consumed(2), ok);
            vm.revertToState(snap);
        }
    }

    function _signBy(uint256 key, bytes memory st, bytes32 psid)
        internal
        view
        returns (IPqzToken.PqzSignedVerdict memory)
    {
        IPqzToken.PqzVerdict memory v = _verdict(tok, st, PROOF);
        v.proofSystemId = psid;
        return _sign(tok, key, v);
    }

    /// The inherited hold: a revoked verifier stops both forms, a transferred one opens both, and with no administrator left
    /// they stay stopped. A fixed verifier cannot be revoked.
    function test_between_verifierRevoked_bothFormsHeld() public {
        _useOffchain(false, "revoked");
        _stepA(2, 0);
        _bothForms(VKEY, "");
        bytes32 c = _uid();
        vm.prank(ownerA);
        tok.pqzRevokeVerifier(c);
        bytes memory revoked = _err(IPqzToken.PqzVerifierRevoked.selector);
        _bothForms(VKEY, revoked);
        bytes32 next = nid(vm.addr(VKEY2));
        uint256 snap = vm.snapshotState();
        vm.prank(ownerA);
        tok.pqzSetVerifier(next, c);
        _bothForms(VKEY2, "");
        vm.revertToState(snap);

        _renounce();
        vm.prank(ownerA);
        vm.expectRevert(abi.encodeWithSelector(IAdmin.NotAdmin.selector, nid(ownerA)));
        tok.pqzSetVerifier(next, c);
        _bothForms(VKEY, revoked);
        _bothForms(VKEY2, revoked);

        vFixed = true;
        _fresh("fixed");
        _stepA(2, 0);
        c = _uid();
        vm.prank(ownerA);
        vm.expectRevert(IPqzToken.PqzVerifierFixed.selector);
        tok.pqzRevokeVerifier(c);
        _bothForms(VKEY, "");
    }

    /// PQP-0036: with the auditor link the payment waits for it.
    function test_between_linkPending() public {
        pLink = true;
        _fresh("link");
        _stepA(2, 0);
        Pay memory p = _pp(false, false, true, 2);
        _refusedP(p, _err(IPqzPool.PoolLinkPending.selector));
        _landLink(2);
        _landP(p);
    }

    // ------------------------------------------------------------------ the terms in force (PTX-0009 through PPX-0042 step 3)

    function test_terms_eachWord() public {
        _stepA(2, 0);
        bytes memory e = _err(IConfidentialTax.TaxTermsMismatch.selector);
        for (uint256 i; i < 7; ++i) {
            Pay memory p = _pp(false, true, true, 2);
            if (i == 0) p.b.taxRateLo += 1;
            else if (i == 1) p.b.taxFloor += 1;
            else if (i == 2) p.b.taxRateHi -= 1;
            else if (i == 3) p.b.taxCap += 1;
            else if (i == 4) p.b.minAmt -= 1;
            else if (i == 5) p.b.feeRateLo -= 1;
            else p.b.feeFloor += 1;
            _refusedP(p, i < 5 ? e : _err(IConfidentialTax.FeeFloorMismatch.selector));
        }
        Pay memory x = _pp(false, true, true, 2);
        x.b.taxAccount = more[2];
        _refusedP(x, abi.encodeWithSelector(IConfidentialTax.TaxAccountMismatch.selector, carol, more[2]));
        x = _pp(false, true, true, 2);
        x.b.taxClass = 2; // class 1's words under class 2's name
        _refusedP(x, e);
        _landP(_pp(false, true, true, 2));
    }

    /// PPX-0014 with a fixed floor in force and no fee leg: words 8 and 9 of the statement are 0 and the payment lands; the floor
    /// named by the caller is refused.
    function test_noFeeLeg_floorsInForce_wordsZero() public {
        _stepA(2, 0);
        bytes32 c = _uid();
        vm.prank(minter34);
        _t().setConfFeeFloors(0, 7, c);
        Pay memory p = _pp(false, false, true, 2);
        p.b.feeFloor = 7;
        _refusedP(p, _bad(7));
        p.b.feeFloor = 0;
        // after the header, `π` and `cw`
        bytes memory st = _ptax().poolPayWithTaxStatement(p.b, p.o);
        assertEq(_slice(st, 192 + 48 + 64 + 8 * 32, 64), new bytes(64), "the fee words");
        assertEq(st, _stRef(p, aud), "the statement");
        _landChecked(p, 0);
    }

    /// The configuration changed between the steps refuses the old split and takes a new one; an announced change counts from its
    /// `eta`, a disable of feature 23 meanwhile or not; the blob keeps the words the payment landed under.
    function test_between_termsChanged() public {
        _stepA(2, 0);
        _stepA(3, 0);
        Pay memory p = _pp(false, false, true, 2);
        bytes32 c = _uid();
        vm.prank(minter34);
        _t().setTaxAccountOf(bob, more[2], c); // the record's recipient's own account
        _refusedP(p, abi.encodeWithSelector(IConfidentialTax.TaxAccountMismatch.selector, more[2], carol));
        vm.prank(minter34);
        _t().setTaxAccountOf(bob, 0, c);
        vm.prank(issuer);
        _t().setConfMinAmt(11, c);
        _refusedP(p, _err(IConfidentialTax.TaxTermsMismatch.selector));
        p.b.minAmt = 11;
        vm.mockCall(address(factory), abi.encodeCall(IOpenFactory.noticePeriod, ()), abi.encode(uint64(3 days)));
        vm.prank(issuer);
        _t().setConfTaxClass(1, 1, 90_000, 0, false, 0, c);
        _disableTax();
        bytes32 ref = _landP(p);
        bytes32 h = tok.transferCiphertextHash(ref);
        vm.warp(block.timestamp + 3 days);
        p = _pp(false, false, true, 3);
        p.b.minAmt = 11;
        _refusedP(p, _err(IConfidentialTax.TaxTermsMismatch.selector));
        (p.b.taxRateLo, p.b.taxRateHi) = (90_000, 90_000);
        _landP(p);
        assertEq(tok.transferCiphertextHash(ref), h, "the old terms stay readable");
    }

    // ------------------------------------------------------------------ the parties, their keys and seats (steps 4 and 5)

    function test_parties_refused() public {
        _stepA(2, 0);
        Pay memory p = _pp(false, true, true, 2);
        bytes32[2] memory dup = [bob, carol];
        for (uint256 i; i < 2; ++i) {
            p.b.feePayee = dup[i];
            _refusedP(p, _err(IPqzToken.DuplicateRecipient.selector, dup[i]));
        }
        p.b.feePayee = aud;
        _refusedP(p, _err(IPqzToken.AuditorAsParty.selector, aud));
        p.b.feePayee = POOL_SINK;
        _refusedP(p, _err(IPqzPool.PoolSinkReserved.selector));
        p.b.feePayee = MetaTxLib.pad(MetaTxLib.SHIELD_POOL);
        _refusedP(p, _err(IUALedger.ShieldPoolNotPayable.selector));
        p.b.feePayee = MetaTxLib.pad(MetaTxLib.UA_POOL);
        _refusedP(p, _err(IUALedger.UAPoolNotPayable.selector));
        p.b.feePayee = _mldsaUA(99);
        _refusedP(p, _err(IPqzToken.AccountNotRegistered.selector, p.b.feePayee));
        p.b.feePayee = feeUA;
        _landP(p);
        // the default account set between the steps to the record's recipient
        _stepA(3, 0);
        p = _pp(false, false, true, 3);
        bytes32 c = _uid();
        vm.prank(issuer);
        _t().setConfTaxAccount(bob, c);
        p.b.taxAccount = bob;
        _refusedP(p, _err(IRegulatedToken.TaxRecipientIsPayee.selector));
    }

    /// The decoder of op 17 admits a zero payee and a zero tax account, so the token is the only guard: the record's recipient
    /// and the account's slot zeroed by the test alone.
    function test_zeroParties_refused() public {
        _stepA(2, 0);
        Pay memory p = _pp(false, false, true, 2);
        uint256 snap = vm.snapshotState();
        _put(bob, 0, abi.encodeCall(IPqzPool.poolStepA, (p.b.nullifier)));
        _refusedP(p, _err(IPqzToken.AccountNotRegistered.selector, bytes32(0)));
        vm.revertToState(snap);
        _put(carol, 0, abi.encodeCall(IConfidentialTax.confTaxAccount, ()));
        p.b.taxAccount = 0;
        _refusedP(p, _err(IPqzToken.AccountNotRegistered.selector, bytes32(0)));
        vm.revertToState(snap);
        _landP(_pp(false, false, true, 2));
    }

    /// Every slot the view `q` reads that holds `x` set to `y`.
    function _put(bytes32 x, bytes32 y, bytes memory q) internal {
        vm.record();
        (bool ok,) = address(tok).staticcall(q);
        assertTrue(ok);
        (bytes32[] memory r,) = vm.accesses(address(tok));
        uint256 hits;
        for (uint256 i; i < r.length; ++i) {
            if (vm.load(address(tok), r[i]) != x) continue;
            vm.store(address(tok), r[i], y);
            ++hits;
        }
        assertGt(hits, 0);
    }

    /// Each key read at the version named; an unproven one of any party, or the auditor's, on a `PRECOMPILE` token.
    function test_keys_staleOrUnproven_refused() public {
        _stepA(2, 0);
        bytes32[4] memory who = [bob, carol, feeUA, aud];
        for (uint256 i; i < 4; ++i) {
            Pay memory p = _pp(false, true, true, 2);
            (uint64 v, address ptr, bytes32 h,) = reg.pqzKeyOf(who[i]);
            bytes memory q = abi.encodeCall(IUARegistry.pqzKeyOf, (who[i]));
            vm.mockCall(address(reg), q, abi.encode(v, ptr, h, false));
            _refusedP(p, _err(IPqzToken.AccountNotRegistered.selector, who[i]));
            vm.mockCall(address(reg), q, abi.encode(v, ptr, h, true));
            if (i == 0) p.b.payeeKeyVersion = 1;
            else if (i == 1) p.b.taxKeyVersion = 1;
            else p.b.feeKeyVersion = 1;
            if (i < 3) {
                _refusedP(p, abi.encodeWithSelector(IPqzToken.StaleKeyVersion.selector, who[i], uint64(1), uint64(0)));
            }
        }
        _landP(_pp(false, true, true, 2));
    }

    /// `ua`'s key on `tok` replaced `n` times: a scoped record on an `OFFCHAIN` token, else the registry's, proven.
    function _rotate(bytes32 ua, uint64 n) internal {
        bool off = tok.pqzVerifyConfig().pqzVerifyMode == PqzCore.OFFCHAIN;
        for (uint64 i; i < n; ++i) {
            if (off) {
                _scoped(ua, address(tok), _spk(++keySeed), vOpening);
                continue;
            }
            uint64 v = _ver(ua) + 1;
            reg.setPqzKey(ua, v, _pk(++rotSeed), keccak256(hex"aa"), _pqAuth());
            reg.storePqzPop(ua, v, hex"aa");
        }
    }

    uint8 internal rotSeed = 120; // key bytes no fixture registers

    /// PPX-0021, PPX-0043: the payee, the tax account, the fee payee and the auditor each at a version of its own (1 to 4)
    /// after step A: the call made before is stale, the one made after lands in one group and in two, its statement, tails,
    /// slots, logs and disclosures at those versions; in class 2 under a fee floor, so that a swap of two term words shows.
    function test_between_keyRotated() public {
        for (uint256 s; s < 2; ++s) {
            if (s == 1) _useOffchain(true, "rotated");
            _stepA(2, 0);
            Pay memory old = _pp(s == 1, true, true, 2);
            bytes32[4] memory who = [bob, carol, feeUA, aud];
            for (uint64 i; i < 4; ++i) {
                _rotate(who[i], i + 1);
                assertEq(_ver(who[i]), i + 1);
            }
            _refusedP(old, abi.encodeWithSelector(IPqzToken.StaleKeyVersion.selector, bob, uint64(0), uint64(1)));
            bytes32 c = _uid();
            vm.prank(minter34);
            _t().setConfFeeFloors(0, 7, c);
            Pay memory p = _pp(s == 1, true, true, 2);
            (p.b.taxClass, p.b.taxRateLo, p.b.taxFloor) = (2, 0, 5);
            (p.b.taxRateHi, p.b.taxCap) = (1_000_000, type(uint64).max);
            (p.b.feeRateLo, p.b.feeFloor) = (0, 7);
            assertEq(_ptax().poolPayWithTaxStatement(p.b, p.o), _stRef(p, aud), "the statement");
            _landChecked(p, 0);
        }
    }

    /// Two of the four keys equal by their bytes, at two pointers, under distinct UAs (possible on an `OFFCHAIN` token):
    /// `KeyReused` names the UA of the later one, for every pair, in one group and in two.
    function test_keyReused_eachPair() public {
        for (uint256 s; s < 2; ++s) {
            _useOffchain(s == 1, bytes32(s + 7));
            _stepA(2, 0);
            Pay memory p = _pp(s == 1, true, true, 2);
            bytes32[4] memory who = [bob, carol, feeUA, aud];
            for (uint256 i; i < 4; ++i) {
                for (uint256 j = i + 1; j < 4; ++j) {
                    bytes memory q = abi.encodeCall(IUARegistry.pqzScopedKeyOf, (who[j], address(tok)));
                    (, bytes memory own) = address(reg).staticcall(q);
                    (uint64 v, address k, bytes32 h, bool pr) = reg.pqzScopedKeyOf(who[i], address(tok));
                    vm.etch(COPY, k.code);
                    vm.mockCall(address(reg), q, abi.encode(v, COPY, h, pr));
                    _refusedP(p, _err(IPqzToken.KeyReused.selector, who[j]));
                    vm.mockCall(address(reg), q, own);
                }
            }
            _landP(p);
        }
    }

    address internal constant COPY = address(0xC0B1); // another pointer to the same key bytes

    /// PPX-0042 step 6: the tax account and the fee payee take the fee-leg seat at every payment, `feeB` or not; the payee is
    /// read as the untaxed step B reads it: a denied one holds both forms, a frozen one receives by both.
    function test_seats() public {
        _stepA(2, 0);
        _stepA(3, 0);
        _mockOp(11, 1);
        Pay memory p = _pp(false, true, true, 2);
        bytes32[2] memory seats = [carol, feeUA];
        uint256 snap = vm.snapshotState();
        for (uint256 i; i < 2; ++i) {
            _freeze(seats[i]);
            _refusedP(p, _err(IRegulatedToken.FeeRecipientFrozen.selector, seats[i]));
            vm.revertToState(snap);
            _attestDenied(seats[i]);
            _refusedP(p, _deniedErr(seats[i]));
            vm.revertToState(snap);
        }
        _attestDenied(bob);
        bytes memory e = _err(IPqzPool.PoolRecipientRefused.selector, bob);
        _refusedP(p, e);
        (PqzPoolWithdrawStepB memory b, PqzPoolOutput memory o) = _untaxed(3, true);
        vm.expectRevert(e);
        IPqzPool(address(tok)).mtxPoolWithdrawStepB(b, o, PROOF, noVerdict());
        vm.revertToState(snap);
        _freeze(bob);
        _landP(p);
        _pool().mtxPoolWithdrawStepB(b, o, PROOF, noVerdict());
        assertTrue(_consumed(3));
    }

    /// `feeB` to a refused recipient goes to the payee, as the untaxed step B sends it, on a token with the auditor link too;
    /// a denied payee takes neither the credit nor the fee.
    function test_feeB_redirected() public {
        for (uint256 i; i < 2; ++i) {
            if (i == 1) {
                pLink = true;
                _fresh("redirect");
            }
            _stepA(2, FEEB);
            if (i == 1) _landLink(2);
            _freeze(feeTo);
            Pay memory p = _pp(false, false, true, 2);
            uint256 snap = vm.snapshotState();
            _attestDenied(bob);
            _refusedP(p, _err(IPqzPool.PoolRecipientRefused.selector, bob));
            vm.revertToState(snap);
            uint256 had = IUALedger(address(tok)).balanceOfUA(bob);
            vm.expectEmit(address(tok));
            emit IPqzPool.PoolFeeRedirected(p.b.nullifier, feeTo, bob, FEEB);
            _landP(p);
            assertEq(tok.balanceOf(feeToA()), 0);
            assertEq(IUALedger(address(tok)).balanceOfUA(bob), had + FEEB * SCALE);
        }
    }

    /// The auditor replaced between the steps: the copies go to the auditor of the record's epoch, which the blob's record
    /// names, and that auditor is no party.
    function test_between_auditorReplaced() public {
        audBit = true;
        _fresh("aud");
        bytes32 uid = _uid();
        vm.prank(ownerA);
        tok.grantRole(GovernanceBits.AUDITOR, nid(address(0xA0D)), uid);
        _stepA(2, 0);
        bytes32 next = _pqzUA(_pk(41), 41);
        vm.prank(address(0xA0D));
        tok.setAuditorUA(next, 1, _pqAuth(), uid);
        assertEq(tok.auditorUA(), next);
        Pay memory p = _pp(false, true, true, 2);
        p.b.feePayee = aud;
        _refusedP(p, _err(IPqzToken.AuditorAsParty.selector, aud));
        p.b.feePayee = feeUA;
        vm.prank(minter34);
        _t().setTaxAccountOf(bob, aud, uid); // no longer the current auditor, so the configuration takes it
        p.b.taxAccount = aud;
        _refusedP(p, _err(IPqzToken.AuditorAsParty.selector, aud));
        vm.prank(minter34);
        _t().setTaxAccountOf(bob, 0, uid);
        p.b.taxAccount = carol;
        assertEq(_ptax().poolPayWithTaxStatement(p.b, p.o), _stRef(p, aud));
        bytes32 ref = _landP(p);
        _checkLandedP(p);
        assertEq(tok.auditorUAOf(ref), aud);
        _stepA(3, 0);
        p = _pp(false, true, true, 3);
        assertEq(_ptax().poolPayWithTaxStatement(p.b, p.o), _stRef(p, next));
        ref = _landP(p);
        assertEq(tok.auditorUAOf(ref), next);
        (, IPqzTaxedPayment.TaxedBlobView memory v,) = _tax().taxedEntry(ref);
        assertEq(abi.encode(v.auditorUA, v.auditorEpoch), abi.encode(next, 1));
        aud = next; // the expected bytes' auditor
        _checkLandedP(p);
    }

    /// The same on an opening token with a fee leg: the epoch is in the fee blob's record too, the fee payee's only way to it.
    function test_between_auditorReplaced_feeBlob() public {
        audBit = true;
        _useOffchain(true, "audfee");
        bytes32 uid = _uid();
        vm.prank(ownerA);
        tok.grantRole(GovernanceBits.AUDITOR, nid(address(0xA0D)), uid);
        bytes32 next = more[3];
        _scoped(next, address(tok), _spk(++keySeed), true);
        vm.prank(address(0xA0D));
        tok.setAuditorUA(next, 1, _pqAuth(), uid);
        aud = next;
        _stepA(2, 0);
        Pay memory p = _pp(true, true, true, 2);
        _landP(p);
        (address main, IPqzTaxedPayment.TaxedBlobView memory v) = _checkLandedP(p);
        assertTrue(main != v.other && v.other != address(0));
        assertEq(_tax().taxedBlob(v.other).auditorEpoch, 1);
        assertEq(_pool().poolNullifier(p.b.nullifier).auditorEpoch, 1);
    }

    // ------------------------------------------------------------------ the output's shape (PPX-0041)

    function test_shapes_refused() public {
        _stepA(2, 0);
        for (uint256 i; i < 7; ++i) {
            Pay memory p = _pp(false, true, true, 2);
            uint256 n = (i == 0 ? PqzCt.PKP : PqzCt.VP) - 1;
            bytes memory x = new bytes(n);
            if (i == 0) p.o.uPay = x;
            else if (i == 1) p.o.vNet = x;
            else if (i == 2) p.o.vTax = x;
            else if (i == 3) p.o.vNetAuditor = x;
            else if (i == 4) p.o.vTaxAuditor = x;
            else if (i == 5) p.o.vFee = x;
            else p.o.vFeeAuditor = x;
            _refusedP(p, _bad(n));
            p = _pp(false, true, true, 2);
            bytes memory y = i == 0
                ? p.o.uPay
                : i == 1
                    ? p.o.vNet
                    : i == 2
                        ? p.o.vTax
                        : i == 3 ? p.o.vNetAuditor : i == 4 ? p.o.vTaxAuditor : i == 5 ? p.o.vFee : p.o.vFeeAuditor;
            for (uint256 k; k < 8; ++k) {
                y[k] = 0xff;
            }
            _refusedP(p, _err(PoolNotCanonical.selector));
        }
        Pay memory z = _pp(false, true, true, 2);
        z.o.uPay = new bytes(PqzCt.PKP);
        _refusedP(z, _err(IPqzToken.ZeroU.selector));
        _landP(_pp(false, true, true, 2));
    }

    /// A field its form does not use, on each class of token.
    function test_unusedField_refused() public {
        _stepA(2, 0);
        bytes memory mode = _err(IPqzPool.PoolFieldForMode.selector);
        for (uint256 i; i < 13; ++i) {
            Pay memory p = _pp(false, false, true, 2);
            bytes memory e = _bad(PqzCt.VP);
            if (i == 0) {
                (p.o.uFee, e) = (new bytes(PqzCt.PKP), _bad(PqzCt.PKP));
            } else if (i == 1) {
                p.o.vFee = new bytes(PqzCt.VP);
            } else if (i == 2) {
                p.o.vFeeAuditor = new bytes(PqzCt.VP);
            } else if (i == 3) {
                (p.b.feeRateLo, e) = (10_000, _bad(10_000));
            } else if (i == 4) {
                (p.b.feeFloor, e) = (3, _bad(3));
            } else if (i == 5) {
                (p.b.feeKeyVersion, e) = (4, _bad(4));
            } else if (i == 6) {
                (p.o.openingPayee, e) = (_opening(5), mode);
            } else if (i == 7) {
                (p.o.openingFeeAuditor.x25519Eph, e) = (bytes32(uint256(1)), mode);
            } else if (i == 8) {
                (p.b.openingsHash, e) = (bytes32(uint256(1)), mode);
            } else if (i == 9) {
                (p.o.sealedRef, e) = (new bytes(80), _bad(80));
            } else if (i == 10) {
                (p.o.envPayeeKemVersion, e) = (3, _bad(3));
            } else if (i == 11) {
                (p.o.envTaxKemVersion, e) = (4, _bad(4));
            } else {
                (p.o.envPayee, e) =
                (_blob(1, 1_679), abi.encodeWithSelector(IPqzTaxedPayment.PayEnvelopeLength.selector, uint8(0), 1_679));
            }
            _refusedP(p, e);
        }
        aMode = 0;
        _fresh("noaud");
        _stepA(2, 0);
        Pay memory q = _pp(false, false, false, 2);
        q.o.vNetAuditor = new bytes(PqzCt.VP);
        _refusedP(q, _bad(PqzCt.VP));
        q.o.vNetAuditor = "";
        _landP(q);
    }

    /// PPX-0041 on an opening token: every opening of the form and no other, the hash of the five in the output's order, a fee
    /// group of its own, a reference in place of envelopes.
    function test_openings_refused() public {
        _useOffchain(true, "openings");
        _stepA(2, 0);
        bytes memory mode = _err(IPqzPool.PoolFieldForMode.selector);
        Pay memory p = _pp(true, false, true, 2);
        p.b.openingsHash ^= bytes32(uint256(1));
        _refusedP(p, mode);
        p = _pp(true, false, true, 2);
        (p.o.openingPayee, p.o.openingTax) = (p.o.openingTax, p.o.openingPayee);
        _refusedP(p, mode); // a relayer swaps two of them
        p = _pp(true, false, true, 2);
        delete p.o.openingTax;
        _hashOpenings(p);
        _refusedP(p, _bad(0));
        p = _pp(true, false, true, 2);
        p.o.openingFee = _opening(5);
        _hashOpenings(p);
        _refusedP(p, _bad(1_568));
        p = _pp(true, false, true, 2);
        p.o.envPayee = _blob(1, 1_680);
        _refusedP(p, _bad(1_680));
        p = _pp(true, false, true, 2);
        p.o.sealedRef = _blob(3, 79);
        _refusedP(p, abi.encodeWithSelector(IPqzTaxedPayment.PayEnvelopeLength.selector, uint8(2), uint256(79)));
        p.o.sealedRef = _blob(3, 80);
        p.b.payId = 0;
        _refusedP(p, _err(IPqzTaxedPayment.PayEnvelopeWithoutPayId.selector));
        p = _pp(true, true, true, 2);
        p.o.uFee = "";
        _refusedP(p, _bad(0));
        p.o.uFee = new bytes(PqzCt.PKP);
        _refusedP(p, _err(IPqzToken.ZeroU.selector));
        _landP(_pp(true, true, true, 2));
    }

    /// PTX-0011: an envelope needs a `payId` and a KEM version the registry holds; a changed one is another statement.
    function test_envelopes_refused() public {
        _stepA(2, 0);
        Pay memory p = _pp(false, false, true, 2);
        _envs(p, true, true);
        p.b.payId = 0;
        _refusedP(p, _err(IPqzTaxedPayment.PayEnvelopeWithoutPayId.selector));
        p.b.payId = PAY_ID;
        _kem(carol, 4, 0);
        _refusedP(p, abi.encodeWithSelector(IPqzTaxedPayment.PayEnvelopeNoKey.selector, carol, uint64(4)));
        _envs(p, true, true);
        bytes32 a = keccak256(_ptax().poolPayWithTaxStatement(p.b, p.o));
        p.o.envTax[7] ^= 0x01;
        assertTrue(keccak256(_ptax().poolPayWithTaxStatement(p.b, p.o)) != a);
        _landP(p);
    }

    // ------------------------------------------------------------------ the pool off, the sizes, the batch

    function test_noPool_refused() public {
        Pay memory p = _pp(false, false, true, 2);
        // `on`, `sinkPointer`, `withdrawForm`, `assocStep` (`test/v2/layout/namespaces.json`, `pqzPool`)
        vm.store(address(tok), bytes32(uint256(PqzPoolStore.SLOT) + 330), 0);
        assertFalse(_pool().poolOn());
        IPqzPoolTax x = _ptax();
        assertEq(x.poolTaxPsid(), 0);
        vm.expectRevert(IPqzPool.PoolDisabled.selector);
        x.mtxPoolPayWithTax(p.b, p.o, PROOF, noVerdict());
        vm.expectRevert(IPqzPool.PoolDisabled.selector);
        x.poolPayWithTaxStatement(p.b, p.o);
    }

    /// PPX-0043's largest blobs at this set under the 64 KiB code ceiling, the SSTORE2 prefix included.
    function test_blobSize_underCeiling() public pure {
        uint256 shared = 156 + PqzCt.PKP + 6 * PqzCt.VP + 32 + 2 * 1_688 + 32 + 33 + 65;
        uint256 open = 156 + PqzCt.PKP + 4 * PqzCt.VP + 80 + 3 * OPEN + 32 + 25 + 65;
        assertLe(shared + 1, 65_536);
        assertLe(open + 1, 65_536);
    }

    /// PPX-0040: in no batch.
    function test_batch_refused() public {
        MetaTxLib.UAMetaTransaction[] memory ms = new MetaTxLib.UAMetaTransaction[](1);
        ms[0].data = abi.encodePacked(IPqzPoolTax.mtxPoolPayWithTax.selector);
        IUARegistry.UASig[] memory sigs = new IUARegistry.UASig[](1);
        vm.expectRevert(
            abi.encodeWithSelector(IMetaTx.MtxNotBatchable.selector, IPqzPoolTax.mtxPoolPayWithTax.selector)
        );
        tok.mtxBatch(ms, sigs);
    }

    /// Every view `PqzPoolViewLib` answers, through the token's face and decoded by its ABI: a module entry of such a view
    /// declares no return value (`script/modules/gen_faces.py`), so one whose body no longer ends in the library's answer
    /// would answer empty, and its call here would revert. The records' values: `PqzPoolViews.t.sol`.
    function test_everyPoolView_decodesThroughTheFace() public {
        string[] memory cut = vm.split(vm.readFile("src/pqz/pool/PqzPoolLayer.sol"), "_view(PqzPoolViewLib.");
        assertEq(cut.length - 1, 25, "a pool view this test does not call");
        IPqzPool p = _pool();
        uint64 n = p.poolNextIndex(); // 1
        _stepA(2, 0);
        assertEq(p.poolNextIndex(), n + 1, "poolNextIndex");
        _landP(_pp(false, true, true, 2));
        PqzPoolDigest memory nf = _nf(2);

        assertTrue(p.poolOn(), "poolOn"); // 2
        assertEq(p.poolConfig().maxFee, 100, "poolConfig"); // 3
        assertTrue(p.poolConstant()[5] != 0, "poolConstant"); // 4
        (bytes32 sink, address key, bytes32 seed) = p.poolSink(); // 5
        assertTrue(sink == POOL_SINK && key.code.length != 0 && seed != 0, "poolSink");
        assertTrue(p.poolPsid() != 0, "poolPsid"); // 6
        assertTrue(p.poolWithdrawForm() != 0, "poolWithdrawForm"); // 7
        assertEq(p.poolAssocStep(), 0, "poolAssocStep"); // 8
        (PqzPoolDigest[30] memory ring, uint64 c) = p.poolRoots(); // 9
        assertTrue(c != 0 && ring[(c - 1) % 30].w0 != 0, "poolRoots");
        assertEq(p.poolLeaves(0, n + 1).length, n + 1, "poolLeaves"); // 10
        assertEq(p.poolReservedLeaves(), 0, "poolReservedLeaves"); // 11
        assertEq(p.poolNullifier(nf).kind, 3, "poolNullifier"); // 12
        assertTrue(p.poolStepA(nf).consumed, "poolStepA"); // 13
        assertFalse(p.poolLink(nf).linked, "poolLink"); // 14
        assertEq(p.poolDepositCount(), 0, "poolDepositCount"); // 15
        uint256 s = uint256(keccak256(abi.encode(bob, uint256(PqzPoolStore.SLOT) + 128))); // depositsOf[bob] = [5]
        vm.store(address(tok), bytes32(s), bytes32(uint256(1)));
        vm.store(address(tok), keccak256(abi.encode(s)), bytes32(uint256(5)));
        assertEq(p.poolDepositCount(bob), 1, "poolDepositCount of an account"); // 16
        assertEq(p.poolDeposit(0).depositor, 0, "poolDeposit"); // 17
        assertEq(p.poolDepositAt(bob, 0), 5, "poolDepositAt"); // 18
        assertEq(p.poolDeposits(0, 1).length, 0, "poolDeposits"); // 19
        assertEq(p.poolDeliveryCount(), 0, "poolDeliveryCount"); // 20
        assertEq(p.poolDeliveries(0, 1).length, 0, "poolDeliveries"); // 21
        (, c,) = p.poolAssocRoots(); // 22
        assertEq(c, 0, "poolAssocRoots");
        (, c) = p.poolAspRoots(); // 23
        assertEq(c, 0, "poolAspRoots");
        uint64[] memory done;
        (done, c) = p.poolCompletions(0, 1); // 24
        assertTrue(done.length == 0 && c == 0, "poolCompletions");
        PqzPoolSpendRecord[] memory spends;
        (spends, c) = p.poolSpends(0, 100); // 25
        assertTrue(c == 2 && spends.length == 2, "poolSpends");
        assertEq(abi.encode(spends[0].stepA), abi.encode(p.poolStepA(nf)), "the log's record is the view's");
    }
}

/// Kind 12, with the token's own deny list (bit 9).
contract PqzPoolTax12Test is PqzPoolTaxBase {
    function _isWrapped() internal pure override returns (bool) {
        return false;
    }

    function _lists() internal pure override returns (bool) {
        return true;
    }
}

/// Kind 13, with the registry's deny mask (bit 28 `KYC`).
contract PqzPoolTax13Test is PqzPoolTaxBase {
    function _isWrapped() internal pure override returns (bool) {
        return true;
    }

    function _denylist() internal pure override returns (bool) {
        return true;
    }

    /// PPX-0042 step 6: the compliance registry unavailable for a seat, the payee or `feeB`'s recipient is its own refusal,
    /// never a decision: no payment and no redirect; the registry back, the same call lands.
    function test_registryUnavailable_refused() public {
        _stepA(2, 0);
        _stepA(3, FEEB);
        Pay memory p = _pp(false, true, true, 2);
        Pay memory q = _pp(false, false, true, 3);
        bytes32[4] memory who = [carol, feeUA, bob, feeTo];
        bytes memory e = abi.encodeWithSelector(IRegulatedToken.ComplianceRegistryUnavailable.selector, address(creg));
        for (uint256 i; i < 4; ++i) {
            bytes memory one = abi.encodeWithSelector(IComplianceRegistry.hasFlags.selector, who[i]);
            vm.mockCallRevert(address(creg), one, "");
            _refusedP(i < 3 ? p : q, e);
            vm.mockCall(address(creg), one, abi.encode(true));
        }
        _landP(p);
        _landP(q);
        assertEq(tok.balanceOf(feeToA()), FEEB * SCALE, "no redirect");
    }
}
