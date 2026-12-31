// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {PqzPoolTaxFixture} from "./PqzPoolTaxFixture.sol";
import {PQZ_UID} from "../helpers/PqzRegistryBase.sol";
import {noVerdict} from "../helpers/PqzVerdicts.sol";
import {nid} from "../../helpers/Ids.sol";
import {IFactoryToken} from "../../../src/factory/IFactoryToken.sol";
import {IOpenFactory} from "../../../src/factory/IOpenFactory.sol";
import {GovernanceBits} from "../../../src/governance/GovernanceBits.sol";
import {NormalPqzToken} from "../../../src/pqz/NormalPqzToken.sol";
import {WrappedPqzToken} from "../../../src/pqz/WrappedPqzToken.sol";
import {IPqzSecondAuditor} from "../../../src/pqz/IPqzSecondAuditor.sol";
import {IPqzToken} from "../../../src/pqz/IPqzToken.sol";
import {PqzCore} from "../../../src/pqz/PqzCore.sol";
import {PqzCt} from "../../../src/pqz/PqzCt.sol";
import {PqzSet} from "../../../src/pqz/PqzSet.sol";
import {
    PqzPoolDigest,
    PqzPoolOutput,
    PqzPoolSpendRecord,
    PqzPoolWithdrawHidden,
    PqzPoolWithdrawStepA,
    PqzPoolWithdrawStepB
} from "../../../src/pqz/pool/PqzPoolTypes.sol";

/// @notice The client of the pool's payouts with a second auditor C on the tokens of `PqzPoolTaxFixture` (kinds 12 and 13), or
///         where `_regulated` is false on ones of kinds 4 and 5: a call's fields from filler ciphertexts, and the statement, the blob and `ctx` it computes itself (SAU-0026, SAU-0033, SAU-0038).
///         The proofs are mocked: ops 9 and 20 to 22 answer 1 unless a test changes it. UNAUDITED.
abstract contract PqzPoolSecondAuditorKit is PqzPoolTaxFixture {
    uint64 internal constant FEE_A = 5;
    bytes32 internal cAud; // C
    bool internal creator; // the next token's `ragequitMode`

    /// A payout's output and what it was made of in 64-bit lanes: `u`, `v_R`, `v_a`, `v_c`.
    struct Out {
        PqzPoolOutput o;
        bytes vC;
        IPqzToken.PqzOpening oC;
        bytes[4] raw;
    }

    struct Merged {
        PqzPoolWithdrawHidden w;
        IPqzSecondAuditor.PqzPoolWithdrawHiddenSecondAuditorArgs a;
        Out x;
    }

    struct StepB {
        PqzPoolWithdrawStepB b;
        IPqzSecondAuditor.PqzPoolWithdrawStepBSecondAuditorArgs a;
        Out x;
    }

    function setUp() public virtual override {
        super.setUp();
        _mockOp(20, 1);
        _mockOp(21, 1);
        _mockOp(22, 1);
        cAud = _pqzUA(_pk(90), 90);
        if (_regulated()) return;
        if (_isWrapped()) _releaseWrapped();
        pMatrix = 1; // without a tax feature a `PRECOMPILE` token of the Cauchy matrix has the merged form and no step A
        _newPool("plain");
    }

    /// False on the suite's tokens of kinds 4 and 5: the same settings without the regulated layer and the tax features.
    function _regulated() internal pure virtual returns (bool) {
        return true;
    }

    function _plainCfg() internal view returns (IFactoryToken.TokenConfig memory c) {
        c = _cfg(uint256(1) << 40);
        if (_isWrapped()) {
            (c.features, c.lockedFeatures, c.roles.minter) = (uint256(1) << GovernanceBits.PAYABLE, 0, 0);
            c.legs = new IFactoryToken.Leg[](1);
            c.legs[0] = IFactoryToken.Leg(address(usd), 1, 1);
        }
        (c.conf.pqzPool.mode, c.conf.pqzPool.maxFee, c.conf.pqzPool.hashMatrix) = (1, 100, pMatrix);
        c.conf.pqzPool.auditorLink = pLink;
        if (creator) c.conf.pqzPool.ragequitMode = 1;
        if (!audBit) return c;
        c.features |= uint256(1) << GovernanceBits.AUDITOR;
        (c.admin, c.lockedFeatures) = (nid(ownerA), 0);
    }

    /// A fresh token with a pool, of the settings in force and the suite's kind.
    function _newPool(bytes32 id) internal {
        if (_regulated()) _fresh(id);
        else _usePlain(_plainCfg(), id);
    }

    function _usePlain(IFactoryToken.TokenConfig memory c, bytes32 id) private {
        delete pend[alice];
        delete accOf[alice];
        address t = factory.createToken(_kindOf(), 1, abi.encode(c), id);
        bytes32[4] memory us = [alice, bob, carol, aud];
        for (uint256 i; vMode == PqzCore.OFFCHAIN && i < 4; ++i) {
            _scoped(us[i], t, _spk(++keySeed), vOpening);
        }
        (tok, w) = (NormalPqzToken(t), WrappedPqzToken(payable(t)));
        _shieldTo(alice, FUND);
    }

    function _kindOf() internal pure returns (IOpenFactory.TokenKind) {
        if (_regulated()) return _kind();
        return _isWrapped() ? IOpenFactory.TokenKind.WRAPPED_PQZ : IOpenFactory.TokenKind.NORMAL_PQZ;
    }

    function _taxCfg() internal view virtual override returns (IFactoryToken.TokenConfig memory c) {
        c = super._taxCfg();
        if (creator) c.conf.pqzPool.ragequitMode = 1;
    }

    function _second() internal view returns (IPqzSecondAuditor) {
        return IPqzSecondAuditor(address(tok));
    }

    /// `_useOffchain` with C's scoped key.
    function _useOff(bool open, bytes32 id) internal {
        (vMode, vUA, vOwnKey, vOpening) = (PqzCore.OFFCHAIN, vA, true, open);
        _newPool(id);
        _scoped(cAud, address(tok), _spk(++keySeed), open);
    }

    /// A token of the merged form: `PRECOMPILE`, the Cauchy matrix, no link, no association, and no tax feature. Where the set has
    /// no merged form the caller skips.
    function _useMerged(bytes32 id) internal {
        vm.skip(!PqzSet.POOL_MERGED_WITHDRAW);
        if (!_regulated()) {
            IFactoryToken.TokenConfig memory p = _plainCfg();
            (p.conf.pqzPool.hashMatrix, p.conf.pqzPool.auditorLink) = (0, false);
            _usePlain(p, id);
            assertEq(_pool().poolWithdrawForm(), 1, "the merged form");
            return;
        }
        IFactoryToken.TokenConfig memory c = _regCfg();
        c.grantDelay = 0;
        (c.conf.pqzPool.mode, c.conf.pqzPool.maxFee) = (1, 100);
        if (creator) c.conf.pqzPool.ragequitMode = 1;
        address t = factory.createToken(_kind(), 1, abi.encode(c), id);
        (tok, w) = (NormalPqzToken(t), WrappedPqzToken(payable(t)));
        assertEq(_pool().poolWithdrawForm(), 1, "the merged form");
        _shieldTo(alice, FUND);
    }

    function _isOpen() internal view returns (bool) {
        return tok.pqzVerifyConfig().pqzOpening;
    }

    // ------------------------------------------------------------------ the calls

    /// The current root of the note tree.
    function _rootNow() internal view returns (PqzPoolDigest memory) {
        (PqzPoolDigest[30] memory roots, uint64 n) = _pool().poolRoots();
        return roots[(n - 1) % 30];
    }

    /// An output with C's copy from `seed`; the auditor's copy where the token's mode has it; on an opening token every opening.
    function _outC(uint256 seed) internal view returns (Out memory x) {
        bool a_ = _hasAud();
        x.raw[0] = _blob(seed * 1000 + 700, PqzCt.PK);
        x.raw[1] = _blob(seed * 1000 + 701, PqzCt.V);
        if (a_) x.raw[2] = _blob(seed * 1000 + 702, PqzCt.V);
        x.raw[3] = _blob(seed * 1000 + 703, PqzCt.V);
        (x.o.u, x.o.vRecipient) = (_packed(x.raw[0]), _packed(x.raw[1]));
        (x.o.vAuditor, x.vC) = (_packed(x.raw[2]), _packed(x.raw[3]));
        if (!_isOpen()) return x;
        x.o.openingTo = _opening(seed + 20);
        if (a_) x.o.openingAuditor = _opening(seed + 30);
        x.oC = _opening(seed + 40);
    }

    function _hasAud() internal view returns (bool) {
        return uint8(tok.auditorMode()) != 0;
    }

    /// SAU-0033: over the three openings in blob order; 0 on a token without the opening.
    function _openingsHashOf(Out memory x) internal pure returns (bytes32) {
        if (x.oC.mlkemCt.length == 0) return 0;
        return keccak256(abi.encode(x.o.openingTo, x.o.openingAuditor, x.oC));
    }

    function _merged(uint256 seed, bytes32 payId) internal view returns (Merged memory m) {
        PqzPoolWithdrawHidden memory w = m.w;
        (w.chainUid, w.token, w.root) = (_uid(), address(tok), _rootNow());
        (w.nullifier, w.changeLeaf) = (_nf(seed), _c(seed * 3 + 2));
        (w.salt, w.recipient, w.recipientKeyVersion) = (SALT, bob, _ver(bob));
        (w.fee, w.feeRecipient, w.validUntilBlock) = (FEE_A, feeTo, uint64(block.number + 50));
        if (creator) w.vMemo = PqzPoolDigest((uint256(7) << 192) | (uint256(9) << 128), 0);
        m.x = _outC(seed);
        w.openingsHash = _openingsHashOf(m.x);
        (m.a.secondAuditorUA, m.a.secondAuditorKeyVersion, m.a.payId) = (cAud, _ver(cAud), payId);
        (m.a.vSecondAuditor, m.a.openingSecondAuditor) = (m.x.vC, m.x.oC);
    }

    function _landMerged(Merged memory m) internal returns (bytes32) {
        _second().mtxPoolWithdrawHiddenSecondAuditor(m.w, m.x.o, m.a, PROOF, noVerdict());
        return _entry(m.w.nullifier);
    }

    /// The fixture's step A with `FEE_A` to `feeTo`.
    function _saC(uint256 seed, uint64 feeB) internal view returns (PqzPoolWithdrawStepA memory w) {
        w = _sa(seed, feeB);
        (w.fee, w.feeRecipient) = (FEE_A, feeTo);
        if (creator) w.vMemo = PqzPoolDigest((uint256(7) << 192) | (uint256(9) << 128), 0);
    }

    function _argsA(bytes32 payId)
        internal
        view
        returns (IPqzSecondAuditor.PqzPoolWithdrawStepASecondAuditorArgs memory)
    {
        return IPqzSecondAuditor.PqzPoolWithdrawStepASecondAuditorArgs(cAud, payId);
    }

    /// The obligation `seed` to `bob` recorded by step A with C; its proof under the built pool id.
    function _stepAC(uint256 seed, uint64 feeB, bytes32 payId) internal {
        PqzPoolWithdrawStepA memory w = _saC(seed, feeB);
        bytes memory st = _second().poolStepASecondAuditorStatement(w, _argsA(payId));
        IPqzToken.PqzSignedVerdict memory v = _verdictAt(st, _pool().poolPsid());
        _second().mtxPoolWithdrawStepASecondAuditor(w, _argsA(payId), PROOF, v);
    }

    /// Step B of obligation `seed` at the parties' current key versions.
    function _stepBC(uint256 seed) internal view returns (StepB memory s) {
        (s.b.chainUid, s.b.token, s.b.nullifier) = (_uid(), address(tok), _nf(seed));
        (s.b.recipientKeyVersion, s.b.validUntilBlock) = (_ver(bob), uint64(block.number + 50));
        if (_second().poolStepASecondAuditor(s.b.nullifier).stepA.feeB != 0) s.b.feeRecipient = feeTo;
        s.x = _outC(seed);
        s.b.openingsHash = _openingsHashOf(s.x);
        s.a.secondAuditorKeyVersion = _ver(cAud);
        (s.a.vSecondAuditor, s.a.openingSecondAuditor) = (s.x.vC, s.x.oC);
    }

    function _verdictB(StepB memory s) internal view returns (IPqzToken.PqzSignedVerdict memory) {
        return _verdictAt(_second().poolStepBSecondAuditorStatement(s.b, s.x.o, s.a), _second().poolSecondAuditorPsid());
    }

    function _landB(StepB memory s) internal returns (bytes32) {
        IPqzToken.PqzSignedVerdict memory v = _verdictB(s);
        _second().mtxPoolWithdrawStepBSecondAuditor(s.b, s.x.o, s.a, PROOF, v);
        return _entry(s.b.nullifier);
    }

    // ------------------------------------------------------------------ a refusal writes nothing

    /// `data` is refused by the token with `err` and stores no word before it.
    function _refusedCall(bytes memory data, bytes memory err) internal {
        vm.record();
        (bool ok, bytes memory r) = address(tok).call(data);
        (, bytes32[] memory writes) = vm.accesses(address(tok));
        assertFalse(ok, "refused");
        assertEq(r, err, "its name");
        assertEq(writes.length, 0, "no word written before the refusal");
    }

    function _callMerged(Merged memory m) internal pure returns (bytes memory) {
        return
            abi.encodeCall(IPqzSecondAuditor.mtxPoolWithdrawHiddenSecondAuditor, (m.w, m.x.o, m.a, PROOF, noVerdict()));
    }

    function _callA(PqzPoolWithdrawStepA memory w, IPqzSecondAuditor.PqzPoolWithdrawStepASecondAuditorArgs memory a)
        internal
        pure
        returns (bytes memory)
    {
        return abi.encodeCall(IPqzSecondAuditor.mtxPoolWithdrawStepASecondAuditor, (w, a, PROOF, noVerdict()));
    }

    function _callB(StepB memory s) internal pure returns (bytes memory) {
        return
            abi.encodeCall(IPqzSecondAuditor.mtxPoolWithdrawStepBSecondAuditor, (s.b, s.x.o, s.a, PROOF, noVerdict()));
    }

    // ------------------------------------------------------------------ the expected bytes

    function _idRef() internal view returns (bytes32) {
        return pMatrix == 0 ? PqzSet.PQZH_POOL_AUD2_ID_MDS : PqzSet.PQZH_POOL_AUD2_ID_P2;
    }

    function _piRef() internal view returns (bytes memory b) {
        uint256[6] memory p = _pool().poolConstant();
        for (uint256 i; i < 6; ++i) {
            b = bytes.concat(b, bytes8(uint64(p[i])));
        }
    }

    function _headRef(bytes32 tag, bytes32 id, bytes32 ctx) internal view returns (bytes memory) {
        return bytes.concat(abi.encode(tag, id, block.chainid, address(tok), PQZ_UID, ctx), _piRef());
    }

    function _tagRef2(string memory name, string memory flags) internal pure returns (bytes32) {
        return keccak256(bytes(string.concat("SCAAS-PQZ-OP-POOL-", name, "-", flags, "-V1")));
    }

    /// SAU-0026: `pk_R ‖ [pk_a] ‖ pk_c ‖ u ‖ v_R ‖ [v_a] ‖ v_c`; `epochAud` 0 without the auditor's copy.
    function _tailRef(Out memory x, bytes32 to, bytes32 epochAud) internal view returns (bytes memory k) {
        k = _keyOf(to);
        if (epochAud != 0) k = bytes.concat(k, _keyOf(epochAud));
        return bytes.concat(k, _keyOf(cAud), bytes.concat(x.raw[0], x.raw[1], x.raw[2], x.raw[3]));
    }

    string internal constant D_TYPE = "PqzPoolDelivery(uint8 kemScheme,bytes kemCt,bytes sealedNote,bytes creatorMemo)";
    string internal constant G_TYPE = "PqzPoolDigest(uint256 w0,uint256 w1)";
    string internal constant B_TYPE =
        "PqzPoolWithdrawStepBSecondAuditor(bytes32 chainUid,address token,PqzPoolDigest nullifier,uint64 recipientKeyVersion,bytes32 openingsHash,address relayer,bytes32 feeRecipient,uint64 validUntilBlock,uint64 secondAuditorKeyVersion)";
    string internal constant A_TYPE =
        "PqzPoolWithdrawStepASecondAuditor(bytes32 chainUid,address token,PqzPoolDigest root,PqzPoolDigest aspRoot,PqzPoolDigest nullifier,PqzPoolDigest changeLeaf,PqzPoolDigest vMemo,bytes16 salt,bytes32 recipient,PqzPoolDigest cw,bytes8 wMemo,address relayer,uint64 fee,bytes32 feeRecipient,uint64 feeB,PqzPoolDelivery delivery,PqzPoolDigest linkCommit,uint64 feeL,uint64 validUntilBlock,bytes32 secondAuditorUA,bytes32 payId)";
    string internal constant H_TYPE =
        "PqzPoolWithdrawHiddenSecondAuditor(bytes32 chainUid,address token,PqzPoolDigest root,PqzPoolDigest nullifier,PqzPoolDigest changeLeaf,PqzPoolDigest vMemo,bytes16 salt,bytes32 recipient,uint64 recipientKeyVersion,address relayer,uint64 fee,bytes32 feeRecipient,bytes32 openingsHash,PqzPoolDelivery delivery,uint64 validUntilBlock,bytes32 secondAuditorUA,uint64 secondAuditorKeyVersion,bytes32 payId)";

    /// The three structs as one ABI value each, so forge's own EIP-712 hashes them.
    struct HiddenCtx {
        bytes32 chainUid;
        address token;
        PqzPoolDigest root;
        PqzPoolDigest nullifier;
        PqzPoolDigest changeLeaf;
        PqzPoolDigest vMemo;
        bytes16 salt;
        bytes32 recipient;
        uint64 recipientKeyVersion;
        address relayer;
        uint64 fee;
        bytes32 feeRecipient;
        bytes32 openingsHash;
        Delivery delivery;
        uint64 validUntilBlock;
        bytes32 secondAuditorUA;
        uint64 secondAuditorKeyVersion;
        bytes32 payId;
    }

    struct Delivery {
        uint8 kemScheme;
        bytes kemCt;
        bytes sealedNote;
        bytes creatorMemo;
    }

    struct StepACtx {
        bytes32 chainUid;
        address token;
        PqzPoolDigest root;
        PqzPoolDigest aspRoot;
        PqzPoolDigest nullifier;
        PqzPoolDigest changeLeaf;
        PqzPoolDigest vMemo;
        bytes16 salt;
        bytes32 recipient;
        PqzPoolDigest cw;
        bytes8 wMemo;
        address relayer;
        uint64 fee;
        bytes32 feeRecipient;
        uint64 feeB;
        Delivery delivery;
        PqzPoolDigest linkCommit;
        uint64 feeL;
        uint64 validUntilBlock;
        bytes32 secondAuditorUA;
        bytes32 payId;
    }

    function _ctxHidden(Merged memory m) internal pure returns (bytes32) {
        HiddenCtx memory c;
        PqzPoolWithdrawHidden memory w = m.w;
        (c.chainUid, c.token, c.root, c.nullifier) = (w.chainUid, w.token, w.root, w.nullifier);
        (c.changeLeaf, c.vMemo, c.salt, c.recipient) = (w.changeLeaf, w.vMemo, w.salt, w.recipient);
        (c.recipientKeyVersion, c.relayer, c.fee) = (w.recipientKeyVersion, w.relayer, w.fee);
        (c.feeRecipient, c.openingsHash, c.validUntilBlock) = (w.feeRecipient, w.openingsHash, w.validUntilBlock);
        c.delivery = Delivery(w.delivery.kemScheme, w.delivery.kemCt, w.delivery.sealedNote, w.delivery.creatorMemo);
        (c.secondAuditorUA, c.payId) = (m.a.secondAuditorUA, m.a.payId);
        c.secondAuditorKeyVersion = m.a.secondAuditorKeyVersion;
        return vm.eip712HashStruct(string.concat(H_TYPE, D_TYPE, G_TYPE), abi.encode(c));
    }

    function _ctxA(PqzPoolWithdrawStepA memory w, bytes32 second, bytes32 payId) internal pure returns (bytes32) {
        StepACtx memory c;
        (c.chainUid, c.token, c.root, c.aspRoot) = (w.chainUid, w.token, w.root, w.aspRoot);
        (c.nullifier, c.changeLeaf, c.vMemo, c.salt) = (w.nullifier, w.changeLeaf, w.vMemo, w.salt);
        (c.recipient, c.cw, c.wMemo, c.relayer) = (w.recipient, w.cw, w.wMemo, w.relayer);
        (c.fee, c.feeRecipient, c.feeB, c.linkCommit) = (w.fee, w.feeRecipient, w.feeB, w.linkCommit);
        c.delivery = Delivery(w.delivery.kemScheme, w.delivery.kemCt, w.delivery.sealedNote, w.delivery.creatorMemo);
        (c.feeL, c.validUntilBlock, c.secondAuditorUA, c.payId) = (w.feeL, w.validUntilBlock, second, payId);
        return vm.eip712HashStruct(string.concat(A_TYPE, D_TYPE, G_TYPE), abi.encode(c));
    }

    function _ctxB(StepB memory s) internal pure returns (bytes32) {
        return vm.eip712HashStruct(
            string.concat(B_TYPE, G_TYPE), bytes.concat(abi.encode(s.b), abi.encode(s.a.secondAuditorKeyVersion))
        );
    }

    /// SAU-0038, form 4: every part as received, the sender's parts zero at full width, C's version last, the count marked.
    function _blobRef(Out memory x, PqzPoolDigest memory nf, bytes16 salt_, bytes32 to, bytes32 epochAud)
        internal
        view
        returns (bytes memory b)
    {
        b = bytes.concat(_r2Ref(x, salt_, to), new bytes(PqzCt.VP));
        if (x.oC.mlkemCt.length != 0) {
            b = bytes.concat(
                b,
                new bytes(PqzCt.PKP),
                bytes.concat(_openRefOr(x.o.openingTo), _openRefOr(x.o.openingAuditor), _openRefOr(x.oC))
            );
        }
        bytes memory kv = abi.encodePacked(_ver(to));
        if (epochAud != 0) kv = abi.encodePacked(kv, _ver(epochAud));
        kv = abi.encodePacked(kv, _ver(cAud));
        return bytes.concat(b, bytes32(0), kv, abi.encode(nf), hex"02", bytes1(uint8(0x80 | kv.length / 8)));
    }

    /// `R2 = salt ‖ P(u) ‖ P(v_R) ‖ [P(v_a)] ‖ P(v_c) ‖ to`.
    function _r2Ref(Out memory x, bytes16 salt_, bytes32 to) internal pure returns (bytes memory) {
        return bytes.concat(bytes.concat(salt_, x.o.u, x.o.vRecipient, x.o.vAuditor), x.vC, to);
    }

    // ------------------------------------------------------------------ what a landing leaves

    /// Every reader's way to the payout `x` of nullifier `nf` to `bob`, from state alone.
    function _checkPayout(Out memory x, PqzPoolDigest memory nf, bytes32 epochAud, bytes32 payId, uint256 index)
        internal
        view
    {
        bytes32 ref = _entry(nf);
        IPqzSecondAuditor.SecondAuditorRecord memory r = _second().secondAuditorOf(ref);
        assertEq(_read(r.blob), _blobRef(x, nf, SALT, bob, epochAud), "the blob");
        assertEq(r.secondAuditorUA, cAud, "C");
        assertEq(
            abi.encode(r.index, r.stateCopy, r.pool, r.legs, r.form),
            abi.encode(index, epochAud != 0, true, uint8(1), uint8(4)),
            "the meta word"
        );
        assertEq(uint256(r.landedBlock), block.number);
        assertEq(r.payId, payId, "the reference");
        assertEq(uint256(r.keyVersion), _ver(cAud), "C's version");
        assertFalse(r.split);
        assertEq(_second().secondAuditorEntryAt(cAud, uint64(index)), ref, "C's list");
        assertEq(uint256(_second().secondAuditorEntryCount(cAud)), index + 1, "once");
        assertEq(_second().secondAuditorEntry(ref), _r2Ref(x, SALT, bob), "R2");
        _checkCopies(x, ref, epochAud);
        assertEq(tok.pqzEntryBlob(ref).length, 0, "no built reader has it");
        assertEq(tok.transferEntry(ref).length, 0);
        assertEq(_pool().poolNullifier(nf).outBlob, r.blob, "the auditor's way in");
        _slot(bob, r.blob, 16, 16 + PqzCt.PKP);
    }

    function _checkCopies(Out memory x, bytes32 ref, bytes32 epochAud) private view {
        IPqzSecondAuditor.SecondAuditorLeg memory l = _second().secondAuditorLeg(ref, 0);
        assertEq(l.ua, bob);
        assertEq(l.u, x.o.u);
        assertEq(l.v, x.o.vRecipient);
        assertEq(l.vAuditor, x.o.vAuditor);
        assertEq(l.vSecondAuditor, x.vC, "C's copy, from state alone");
        assertEq(l.openingSecondAuditor, _openRefOr(x.oC), "C's opening");
        assertEq(uint256(l.auditorKeyVersion), epochAud == 0 ? 0 : _ver(epochAud));
    }

    function _lastSpend() internal view returns (PqzPoolSpendRecord memory) {
        (, uint64 n) = _pool().poolSpends(0, 0);
        (PqzPoolSpendRecord[] memory r,) = _pool().poolSpends(n - 1, 1);
        return r[0];
    }

    /// The slots the call `data` turned from 0 to another word.
    function _newSlots(bytes memory data) internal returns (uint256 n) {
        uint256 snap = vm.snapshotState();
        vm.record();
        (bool ok, bytes memory r) = address(tok).call(data);
        assertTrue(ok, string(r));
        (, bytes32[] memory w) = vm.accesses(address(tok));
        bytes32[] memory now_ = new bytes32[](w.length);
        for (uint256 i; i < w.length; ++i) {
            now_[i] = vm.load(address(tok), w[i]);
        }
        vm.revertToState(snap);
        for (uint256 i; i < w.length; ++i) {
            bool again;
            for (uint256 j; j < i; ++j) {
                again = again || w[j] == w[i];
            }
            if (!again && now_[i] != 0 && vm.load(address(tok), w[i]) == 0) ++n;
        }
    }
}
