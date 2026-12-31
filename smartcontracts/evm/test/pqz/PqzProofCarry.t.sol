// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {Vm} from "forge-std/Vm.sol";
import {MessageHashUtils} from "@openzeppelin/contracts/utils/cryptography/MessageHashUtils.sol";
import {NormalPqzToken} from "../../src/pqz/NormalPqzToken.sol";
import {WrappedPqzToken} from "../../src/pqz/WrappedPqzToken.sol";
import {PqzOffchainBase} from "./helpers/PqzOffchainBase.sol";
import {noVerdict} from "./helpers/PqzVerdicts.sol";
import {PqzOffchainEntriesKit} from "./PqzOffchainEntries.t.sol";
import {PqzCore} from "../../src/pqz/PqzCore.sol";
import {IMetaTx} from "../../src/metatx/IMetaTx.sol";
import {MetaTxLib} from "../../src/common/MetaTxLib.sol";
import {UAKinds} from "../../src/ua/UAKinds.sol";
import {IUARegistry} from "../../src/ua/IUARegistry.sol";
import {IPqzToken} from "../../src/pqz/IPqzToken.sol";
import {IFactoryToken} from "../../src/factory/IFactoryToken.sol";
import {IOpenFactory} from "../../src/factory/IOpenFactory.sol";

/// CTR-PQZ-0082, point 1: `pqzProofCarry`, `PROOF` 0 (the default) or `HASH` 1, written by `init` only at slot 0 byte 31. The field on
/// a kind that is no PQZ kind is `test/v2/PoolConfigField.t.sol`'s; the setter of `proofStore` on a `HASH` token, direct and relayed,
/// `test/governance/GovProofBit.t.sol`'s. The PQZ precompile is mocked (`PqzFixture`). UNAUDITED.
contract PqzProofCarrySettingTest is PqzOffchainBase {
    uint256 internal n;

    function setUp() public {
        _offStack();
        tok = _newToken("proof");
    }

    /// An `OFFCHAIN` config with its own key and no opening: `HASH` is not refused on that pair (the owner's ruling).
    function _off() internal view returns (IFactoryToken.TokenConfig memory c) {
        c = _cfg(uint256(1) << 40);
        (c.conf.pqzVerifyMode, c.conf.pqzVerifierUA, c.conf.pqzOwnKey) = (PqzCore.OFFCHAIN, vA, true);
    }

    function _create(IFactoryToken.TokenConfig memory c) internal returns (NormalPqzToken) {
        return NormalPqzToken(factory.createToken(IOpenFactory.TokenKind.NORMAL_PQZ, 1, abi.encode(c), bytes32(++n)));
    }

    function _refused(IFactoryToken.TokenConfig memory c, bytes memory err) internal {
        vm.expectRevert(err);
        factory.createToken(IOpenFactory.TokenKind.NORMAL_PQZ, 1, abi.encode(c), bytes32(++n));
    }

    function test_proofCarry_viewAndByte() public {
        IFactoryToken.TokenConfig memory c = _off();
        NormalPqzToken p = _create(c);
        c.conf.pqzProofCarry = PqzCore.CARRY_HASH;
        NormalPqzToken h = _create(c);
        assertEq(abi.encode(tok.pqzProofCarry(), p.pqzProofCarry(), h.pqzProofCarry()), abi.encode(0, 0, 1));
        uint256 wp = uint256(vm.load(address(p), PqzCore._STORAGE));
        uint256 wh = uint256(vm.load(address(h), PqzCore._STORAGE));
        assertEq(wh ^ wp, uint256(1) << 248, "byte 31 of slot 0 and nothing else");
    }

    /// 2 and above, on either mode; 0 and 1 are the control above.
    function test_proofCarry_invalid() public {
        IFactoryToken.TokenConfig memory c = _off();
        for (uint256 i; i < 2; ++i) {
            c.conf.pqzProofCarry = i == 0 ? 2 : 255;
            _refused(c, abi.encodeWithSelector(IPqzToken.PqzProofCarryInvalid.selector, c.conf.pqzProofCarry));
        }
        c = _cfg(uint256(1) << 40);
        c.conf.pqzProofCarry = 2;
        _refused(c, abi.encodeWithSelector(IPqzToken.PqzProofCarryInvalid.selector, uint8(2)));
    }

    function test_proofCarry_hashOnPrecompile() public {
        IFactoryToken.TokenConfig memory c = _cfg(uint256(1) << 40);
        c.conf.pqzProofCarry = PqzCore.CARRY_HASH;
        _refused(c, abi.encodeWithSelector(IPqzToken.PqzVerifyConfigInvalid.selector));
        c.conf.pqzProofCarry = 0;
        _create(c); // the control: that field alone
    }

    function test_proofCarry_hashWithLog() public {
        IFactoryToken.TokenConfig memory c = _off();
        (c.conf.pqzProofCarry, c.conf.proofStore) = (PqzCore.CARRY_HASH, PqzCore.LOG);
        _refused(c, abi.encodeWithSelector(IPqzToken.ProofStoreNeedsProof.selector));
        c.conf.proofStore = PqzCore.NONE;
        _create(c); // `HASH` with `NONE`
        (c.conf.pqzProofCarry, c.conf.proofStore) = (0, PqzCore.LOG);
        assertEq(_create(c).proofStore(), PqzCore.LOG); // `PROOF` with `LOG`
        // an invalid `proofStore` keeps its own name on a `HASH` token
        (c.conf.pqzProofCarry, c.conf.proofStore) = (PqzCore.CARRY_HASH, 2);
        _refused(c, abi.encodeWithSelector(IPqzToken.ProofStoreInvalid.selector, uint8(2)));
    }
}

/// CTR-PQZ-0082 point 2 and CTR-PQZ-0083 on every debit entry of kinds 4 and 5, direct and signed (the pool's entries:
/// `pool/PqzPoolProofCarry.t.sol`). Every landing leaves its proof's hash in the debit's record, on every token. On a `HASH` token
/// an entry lands with the proof or without it and leaves the same record; on a `PROOF` token an empty proof is refused. The envelope of a signed form binds
/// whether the proof is there; the holder's `PqzAuth` binds its hash alone, so a third party may land a direct debit without
/// the proof its sender carried, with the same effect. The verifier's signature is real ECDSA; the holder's and the derived
/// subject's ML-DSA are mocked, and a registry mock binds the digest where the digest is the point. UNAUDITED.
contract PqzProofCarryEntriesTest is PqzOffchainEntriesKit {
    NormalPqzToken internal h; // kind 4, OFFCHAIN, HASH
    WrappedPqzToken internal hW; // kind 5, OFFCHAIN, HASH
    bytes32 internal constant PH = keccak256(hex"c0de"); // VPROOF's
    bytes internal constant FLIPPED = hex"c0df";

    function setUp() public override {
        super.setUp();
        pCarry = PqzCore.CARRY_HASH;
        h = _offToken("c-hash", vA, false);
        (vMode, vUA) = (PqzCore.OFFCHAIN, vA);
        hW = _newWrapped("c-whash");
        (vMode, vUA, pCarry) = (0, bytes32(0), 0);
        _shieldOn(h, alice, 1000);
        _wrapShield(hW, 1000);
    }

    /// The `PRECOMPILE` token of `op`'s kind.
    function _pre(uint8 op) internal view returns (NormalPqzToken) {
        return op == UNWRAP ? NormalPqzToken(address(w)) : tok;
    }

    function _t(uint8 op, bool hash) internal view returns (NormalPqzToken) {
        if (op == UNWRAP) return NormalPqzToken(address(hash ? hW : offW));
        return hash ? h : off;
    }

    function _call(NormalPqzToken t, bytes memory cd) internal returns (bytes memory err) {
        (bool ok, bytes memory r) = address(t).call(cd);
        if (!ok) return r;
        assertTrue(err.length == 0);
    }

    /// Entry `op` with `proof` under `sv`: its record of the debit, landed.
    function _land(uint8 op, NormalPqzToken t, bool signed, bytes memory proof, IPqzToken.PqzSignedVerdict memory sv)
        internal
        returns (IPqzToken.DebitRecordView memory)
    {
        uint64 k = t.pqzAccount(alice, 0).sendCounter;
        callProof = proof;
        assertEq(_call(t, _cd(op, t, _u(dId, address(t)), signed, sv)), "", "lands");
        assertEq(t.pqzAccount(alice, 0).sendCounter, k + 1, "one debit");
        return t.pqzDebitRecord(alice, k);
    }

    function _refusedWith(
        uint8 op,
        NormalPqzToken t,
        bool signed,
        bytes memory proof,
        IPqzToken.PqzSignedVerdict memory sv,
        bytes memory err
    ) internal {
        callProof = proof;
        assertEq(_call(t, _cd(op, t, _u(dId, address(t)), signed, sv)), err, "refused by name");
    }

    function _mismatch(uint8 f) internal pure returns (bytes memory) {
        return abi.encodeWithSelector(IPqzToken.PqzVerdictMismatch.selector, f);
    }

    function _stOf(uint8 op, NormalPqzToken t, bool signed) internal view returns (bytes memory) {
        return _stmt(op, t, signed ? _tag(address(t), _u(dId, address(t))) : bytes32(0));
    }

    function _carry(uint8 op, bool signed) internal {
        NormalPqzToken t = _t(op, true);
        IPqzToken.PqzVerdict memory v = _verdict(t, _stOf(op, t, signed), VPROOF);
        IPqzToken.PqzSignedVerdict memory sv = _sign(t, VKEY, v);
        _refusedWith(op, t, signed, FLIPPED, sv, _mismatch(4));
        v.proofHash = 0;
        _refusedWith(op, t, signed, "", _sign(t, VKEY, v), _mismatch(4));
        _refusedWith(op, t, signed, VPROOF, _sign(t, VKEY, v), _mismatch(4));
        v.proofHash = PH;
        sv = _sign(t, VKEY, v); // anew: a signed verdict holds `v` itself, not a copy
        uint256 snap = vm.snapshotState();
        IPqzToken.DebitRecordView memory a = _land(op, t, signed, "", sv);
        vm.revertToState(snap);
        IPqzToken.DebitRecordView memory b = _land(op, t, signed, VPROOF, sv);
        assertEq(abi.encode(a), abi.encode(b), "one record, with the proof or without");
        assertEq(b.proofHash, PH, "the proof's hash");
        assertEq(b.proofStore, 0, "the token's setting");

        t = _t(op, false);
        sv = _sign(t, VKEY, _verdict(t, _stOf(op, t, signed), "")); // over the empty bytes' hash: nothing else refuses
        _refusedWith(op, t, signed, "", sv, abi.encodeWithSelector(IPqzToken.PqzProofMissing.selector));
        sv = _sv(t, _stOf(op, t, signed));
        b = _land(op, t, signed, VPROOF, sv);
        assertEq(abi.encode(b.proofHash, b.p), abi.encode(PH, a.p), "a PROOF token's");
        b = _land(op, _pre(op), signed, VPROOF, noVerdict());
        assertEq(abi.encode(b.proofHash, b.p), abi.encode(PH, a.p), "a PRECOMPILE token's");
    }

    /// The digest `t` asks the registry about for `ua` under `purpose` while `cd` runs (nothing kept of the run).
    function _asked(NormalPqzToken t, bytes memory cd, bytes32 ua, bytes32 purpose) internal returns (bytes32 d) {
        uint256 snap = vm.snapshotState();
        vm.startStateDiffRecording();
        assertEq(_call(t, cd), "", "control: lands");
        Vm.AccountAccess[] memory a = vm.stopAndReturnStateDiff();
        vm.revertToState(snap);
        for (uint256 i; i < a.length; ++i) {
            bytes memory x = a[i].data;
            if (a[i].account != address(reg) || x.length < 100) continue;
            if (bytes4(x) != IUARegistry.requireAuthorized.selector) continue;
            (bytes32 u, bytes32 p, bytes32 g) = abi.decode(_slice(x, 4, 96), (bytes32, bytes32, bytes32));
            if (u == ua && p == purpose) d = g;
        }
        assertTrue(d != 0, "control: asked");
    }

    /// The registry accepts `yes` of `ua` under `purpose` and refuses `no`.
    function _binds(bytes32 ua, bytes32 purpose, bytes32 yes, bytes32 no) internal {
        bytes4 s = IUARegistry.requireAuthorized.selector;
        vm.mockCall(address(reg), abi.encodeWithSelector(s, ua, purpose, yes), "");
        vm.mockCallRevert(address(reg), abi.encodeWithSelector(s, ua, purpose, no), "another digest");
    }

    /// The signed form `op`: signed with the proof and sent without it, and the reverse, is refused by the envelope's signature.
    function _envelope(uint8 op) internal {
        NormalPqzToken t = _t(op, true);
        MetaTxLib.UAEnvelope memory u = _u(dId, address(t));
        IPqzToken.PqzSignedVerdict memory sv = _sv(t, _stOf(op, t, true));
        bytes memory full = _cd(op, t, u, true, sv);
        callProof = "";
        bytes memory bare = _cd(op, t, u, true, sv);
        bytes32 dF = _asked(t, full, dId, UAKinds.PURPOSE_METATX);
        bytes32 dB = _asked(t, bare, dId, UAKinds.PURPOSE_METATX);
        assertTrue(dF != dB, "the struct hashes the proof");
        uint256 snap = vm.snapshotState();
        _binds(dId, UAKinds.PURPOSE_METATX, dF, dB);
        assertEq(_call(t, bare), "another digest", "signed with, sent without");
        assertEq(_call(t, full), "", "the control");
        vm.revertToState(snap);
        _binds(dId, UAKinds.PURPOSE_METATX, dB, dF);
        assertEq(_call(t, full), "another digest", "signed without, sent with");
        assertEq(_call(t, bare), "", "the control");
    }

    /// The direct form `op`: its holder's `PqzAuth` names the proof's hash alone, so whoever sees the pending call lands it
    /// without the proof. The debit, its record and its effects are the sender's; the sender's own call then finds the
    /// account moved.
    function _dropped(uint8 op) internal {
        NormalPqzToken t = _t(op, true);
        IPqzToken.PqzSignedVerdict memory sv = _sv(t, _stOf(op, t, false));
        MetaTxLib.UAEnvelope memory u;
        bytes memory full = _cd(op, t, u, false, sv);
        callProof = "";
        bytes memory bare = _cd(op, t, u, false, sv);
        bytes32 d = _asked(t, full, alice, UAKinds.PURPOSE_ZETHER_AUTH);
        assertEq(_asked(t, bare, alice, UAKinds.PURPOSE_ZETHER_AUTH), d, "one authority for both");
        vm.mockCallRevert(
            address(reg),
            abi.encodeWithSelector(IUARegistry.requireAuthorized.selector, alice, UAKinds.PURPOSE_ZETHER_AUTH),
            "another digest"
        );
        _binds(alice, UAKinds.PURPOSE_ZETHER_AUTH, d, ~d);
        uint64 k = t.pqzAccount(alice, 0).sendCounter;
        uint256 snap = vm.snapshotState();
        assertEq(_call(t, full), "", "the sender's");
        bytes memory rec = abi.encode(t.pqzDebitRecord(alice, k), t.pqzAccount(alice, 0).sendCounter, t.totalShielded());
        vm.revertToState(snap);
        vm.prank(address(0xBAD));
        assertEq(_call(t, bare), "", "a third party's, without the proof");
        assertEq(
            abi.encode(t.pqzDebitRecord(alice, k), t.pqzAccount(alice, 0).sendCounter, t.totalShielded()),
            rec,
            "the same effect"
        );
        assertTrue(_call(t, full).length != 0, "the sender's own call is then refused");
    }

    /// A hash the holder did not sign: the holder's authority over `PH`, the verifier's live verdict over another hash.
    function test_hashNotSignedByHolder_authRejected() public {
        bytes memory st = _stOf(SINGLE, h, false);
        MetaTxLib.UAEnvelope memory u;
        bytes32 d = _asked(h, _cd(SINGLE, h, u, false, _sv(h, st)), alice, UAKinds.PURPOSE_ZETHER_AUTH);
        vm.mockCallRevert(
            address(reg),
            abi.encodeWithSelector(IUARegistry.requireAuthorized.selector, alice, UAKinds.PURPOSE_ZETHER_AUTH),
            "another digest"
        );
        _binds(alice, UAKinds.PURPOSE_ZETHER_AUTH, d, ~d);
        IPqzToken.PqzSignedVerdict memory other = _sign(h, VKEY, _verdict(h, st, FLIPPED));
        _refusedWith(SINGLE, h, false, "", other, abi.encodeWithSelector(IPqzToken.AuthRejected.selector));
        _refusedWith(SINGLE, h, false, FLIPPED, other, abi.encodeWithSelector(IPqzToken.AuthRejected.selector));
        assertEq(_land(SINGLE, h, false, "", _sv(h, st)).proofHash, PH, "the control");
    }

    /// The same binding with a real signature: a native subject's ECDSA over `UAPqzTransferSingle` with the proof.
    function test_envelope_single_ecdsa() public {
        _public(h, vm.addr(NKEY), 0);
        IPqzToken.PqzTransferArgs memory a = _singleA(h, false);
        MetaTxLib.UAEnvelope memory u = _u(nId, address(h));
        IPqzToken.PqzSignedVerdict memory sv =
            _sv(h, h.transferSingleStatement(a, bytes32(0), 0, 0, _tag(address(h), u)));
        bytes[2] memory p = [VPROOF, bytes("")];
        for (uint256 i; i < 2; ++i) {
            IUARegistry.UASig memory auth = _ecdsa(u, a, p[i]);
            uint256 snap = vm.snapshotState();
            assertEq(
                _call(h, _signedSingle(u, a, p[1 - i], auth, sv)),
                abi.encodeWithSelector(IMetaTx.MetaTxBadSignature.selector),
                "the other form"
            );
            assertEq(_call(h, _signedSingle(u, a, p[i], auth, sv)), "", "the form signed");
            vm.revertToState(snap);
        }
    }

    function _signedSingle(
        MetaTxLib.UAEnvelope memory u,
        IPqzToken.PqzTransferArgs memory a,
        bytes memory proof,
        IUARegistry.UASig memory auth,
        IPqzToken.PqzSignedVerdict memory sv
    ) internal view returns (bytes memory) {
        return abi.encodeWithSignature(
            string.concat("mtxConfidentialTransferSingle", SIG_SINGLE),
            u,
            a,
            bytes32(0),
            uint64(0),
            uint8(0),
            proof,
            _pqAuth(),
            bytes(""),
            auth,
            sv
        );
    }

    function _ecdsa(MetaTxLib.UAEnvelope memory u, IPqzToken.PqzTransferArgs memory a, bytes memory proof)
        internal
        view
        returns (IUARegistry.UASig memory auth)
    {
        bytes32 sh = keccak256(
            bytes.concat(
                abi.encode(SINGLE_TYPEHASH, u.from),
                abi.encode(_hashT(a), bytes32(0), uint64(0), uint8(0), keccak256(proof), keccak256("")),
                abi.encode(u.batch, u.nonce, u.validUntil, u.mode, address(0), u.fee, address(0))
            )
        );
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(NKEY, MessageHashUtils.toTypedDataHash(_sepOf(address(h)), sh));
        auth.signature = abi.encodePacked(r, s, v);
    }

    function test_carry_single_direct() public {
        _carry(SINGLE, false);
    }

    function test_carry_single_signed() public {
        _carry(SINGLE, true);
    }

    function test_envelope_single() public {
        _envelope(SINGLE);
    }

    function test_dropped_single() public {
        _dropped(SINGLE);
    }

    function test_carry_singleCompact_direct() public {
        _carry(SINGLE_COMPACT, false);
    }

    function test_carry_singleCompact_signed() public {
        _carry(SINGLE_COMPACT, true);
    }

    function test_envelope_singleCompact() public {
        _envelope(SINGLE_COMPACT);
    }

    function test_dropped_singleCompact() public {
        _dropped(SINGLE_COMPACT);
    }

    function test_carry_transfer_direct() public {
        _carry(MULTI, false);
    }

    function test_carry_transfer_signed() public {
        _carry(MULTI, true);
    }

    function test_envelope_transfer() public {
        _envelope(MULTI);
    }

    function test_dropped_transfer() public {
        _dropped(MULTI);
    }

    function test_carry_compact_direct() public {
        _carry(COMPACT, false);
    }

    function test_carry_compact_signed() public {
        _carry(COMPACT, true);
    }

    function test_envelope_compact() public {
        _envelope(COMPACT);
    }

    function test_dropped_compact() public {
        _dropped(COMPACT);
    }

    function test_carry_unshield_direct() public {
        _carry(UNSHIELD, false);
    }

    function test_carry_unshield_signed() public {
        _carry(UNSHIELD, true);
    }

    function test_envelope_unshield() public {
        _envelope(UNSHIELD);
    }

    function test_dropped_unshield() public {
        _dropped(UNSHIELD);
    }

    function test_carry_refresh_direct() public {
        _carry(REFRESH, false);
    }

    function test_carry_refresh_signed() public {
        _carry(REFRESH, true);
    }

    function test_envelope_refresh() public {
        _envelope(REFRESH);
    }

    function test_dropped_refresh() public {
        _dropped(REFRESH);
    }

    function test_carry_unshieldUnwrap_direct() public {
        _carry(UNWRAP, false);
    }

    function test_carry_unshieldUnwrap_signed() public {
        _carry(UNWRAP, true);
    }

    function test_envelope_unshieldUnwrap() public {
        _envelope(UNWRAP);
    }

    function test_dropped_unshieldUnwrap() public {
        _dropped(UNWRAP);
    }
}
