// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {noVerdict} from "./helpers/PqzVerdicts.sol";
import {IPqzSecondAuditorSigned, PqzSecondAuditorKit} from "./helpers/PqzSecondAuditorKit.sol";
import {PqzOffchainBase} from "./helpers/PqzOffchainBase.sol";
import {SSTORE2} from "../../src/common/SSTORE2.sol";
import {MetaTxLib} from "../../src/common/MetaTxLib.sol";
import {IFactoryToken} from "../../src/factory/IFactoryToken.sol";
import {IOpenFactory} from "../../src/factory/IOpenFactory.sol";
import {IGovernance} from "../../src/governance/IGovernance.sol";
import {IMetaTx} from "../../src/metatx/IMetaTx.sol";
import {ITokenModules} from "../../src/metatx/ITokenModule.sol";
import {IConfidentialToken} from "../../src/confidential/IConfidentialToken.sol";
import {IPqzSecondAuditor} from "../../src/pqz/IPqzSecondAuditor.sol";
import {IPqzToken} from "../../src/pqz/IPqzToken.sol";
import {NormalPqzToken} from "../../src/pqz/NormalPqzToken.sol";
import {PqzCore} from "../../src/pqz/PqzCore.sol";
import {PqzCt} from "../../src/pqz/PqzCt.sol";
import {PqzSet} from "../../src/pqz/PqzSet.sol";
import {PqzSecondAuditorStore} from "../../src/pqz/PqzSecondAuditorStore.sol";
import {IUARegistry} from "../../src/ua/IUARegistry.sol";
import {UAKinds} from "../../src/ua/UAKinds.sol";
import {ZetherTypes} from "../../src/zether/ZetherTypes.sol";
import {kindImplArgs} from "../../script/KindModules.sol";
import {Catalogue} from "../helpers/Catalogue.sol";
import {EnvKit} from "../helpers/EnvKit.sol";
import {nid} from "../helpers/Ids.sol";
import {UACall} from "../ua/UACall.sol";

/// @title The PQZ transfer with a second auditor C (SAU-0004, SAU-0022, SAU-0023, SAU-0030 to SAU-0038, SAU-0078)
/// @notice **UNAUDITED.** Set-sensitive. The proofs are mocked (`PqzMock`); the statements, records and digests are the client's own
///         (`PqzSecondAuditorKit`). `tok` is of a release with the default cap of four payees with both auditors, `tok8` of one
///         with eight.
abstract contract PqzSecondAuditorBase is PqzSecondAuditorKit, PqzOffchainBase {
    NormalPqzToken internal tok8;
    uint16 internal env_;

    function _up() internal {
        vm.pauseGasMetering(); // one transaction for eighteen holders' records and the releases
        _offStack();
        _kit();
        env_ = factory.latestTokenEnvVersion(IOpenFactory.TokenKind.NORMAL_PQZ);
        _releaseWith(2, 8);
        tok = _newToken("second");
        tok8 = _tokenOf(2, "second8");
        _shieldOn(tok, alice, 1000);
        _shieldOn(tok8, alice, 1000);
    }

    /// A further release of the kind on the first one's modules, `bothMax` its cap.
    function _releaseWith(uint64 version, uint256 bothMax) internal returns (address impl) {
        bytes memory args =
            kindImplArgs(4, Catalogue.modulesOn(factory, IOpenFactory.TokenKind.NORMAL_PQZ, env_), "", bothMax);
        bytes32 uid = EnvKit.uidOf(address(factory));
        Catalogue.PoolSchedule memory was = Catalogue.poolScheduleOn();
        vm.prank(registrar);
        impl = factory.deployTokenImplementation(
            IOpenFactory.TokenKind.NORMAL_PQZ, version, env_, type(NormalPqzToken).creationCode, args, uid
        );
        Catalogue.poolScheduleOff(was);
    }

    function _tokenOf(uint64 version, bytes32 s) internal returns (NormalPqzToken t) {
        t = NormalPqzToken(
            factory.createToken(IOpenFactory.TokenKind.NORMAL_PQZ, version, abi.encode(_cfg(uint256(1) << 40)), s)
        );
        _holders(address(t));
    }

    /// An `OFFCHAIN` token of the class `offchain-token`, C and the payees with records of its scope.
    function _off(bool open, bytes32 s) internal returns (NormalPqzToken t) {
        (vMode, vUA, vOwnKey, vOpening) = (PqzCore.OFFCHAIN, vA, true, open);
        t = _newToken(s);
        (vMode, vUA, vOwnKey, vOpening) = (0, bytes32(0), false, false);
        _scoped(cAud, address(t), _spk(++keySeed), open);
        for (uint256 j = 1; j < 2; ++j) {
            _scoped(payee[j], address(t), _spk(++keySeed), open);
        }
        _shieldOn(t, alice, 1000);
    }

    /// The verdict the token's verifier signs over `k`'s statement under the form's own id.
    function _verdictOf(NormalPqzToken t, Pay memory k, bytes memory proof)
        internal
        view
        returns (IPqzToken.PqzSignedVerdict memory)
    {
        bytes memory st = _second(address(t)).transferSecondAuditorStatement(k.t, k.a, "", 0);
        IPqzToken.PqzVerdict memory v = _verdict(t, st, proof);
        v.proofSystemId = _second(address(t)).secondAuditorPsid();
        return _sign(t, VKEY, v);
    }

    /// Alice's signature is taken over `d` alone.
    function _only(bytes32 d) internal {
        vm.mockCallRevert(
            address(reg),
            abi.encodeWithSelector(IUARegistry.requireAuthorized.selector, alice, UAKinds.PURPOSE_ZETHER_AUTH),
            "another digest"
        );
        vm.mockCall(
            address(reg),
            abi.encodeCall(IUARegistry.requireAuthorized, (alice, UAKinds.PURPOSE_ZETHER_AUTH, d, _pqAuth())),
            ""
        );
    }

    // ------------------------------------------------------------------ a landing, read back

    struct Before {
        uint64[8] n;
        uint256 pool;
        uint64 list;
        uint256 benef;
    }

    function _before(NormalPqzToken t, Pay memory k) internal view returns (Before memory b) {
        for (uint256 j; j < k.t.legs.length; ++j) {
            b.n[j] = t.pqzAccount(k.t.legs[j].ua, 0).pendingCount;
        }
        b.pool = t.totalShielded();
        b.list = _second(address(t)).secondAuditorEntryCount(k.a.secondAuditorUA);
    }

    /// The statement the token builds is the client's; the landing is what the client reads back, by every view.
    function _lands(NormalPqzToken t, Pay memory k) internal returns (bytes32 ref) {
        IPqzSecondAuditor q = _second(address(t));
        ZetherTypes.TransferMode mode = ZetherTypes.TransferMode(k.a.recordMode);
        uint256 fee = (k.t.beneficiaryUA == 0 ? 0 : FEE) + k.t.legs.length * k.t.decoyFee;
        bytes memory st = q.transferSecondAuditorStatement(k.t, k.a, "", 0);
        _statement(t, k, st, _head(address(t), k, _direct(mode), fee));
        Before memory b = _before(t, k);
        vm.expectCall(PQZ, abi.encodePacked(uint8(18), uint32(st.length), st, P18));
        ref = _sendC(address(t), k);
        assertEq(b.pool - t.totalShielded(), fee, "the fee");
        _record(t, k, ref, b);
    }

    function _statement(NormalPqzToken t, Pay memory k, bytes memory st, bytes memory head) internal view {
        bool aud_ = k.t.legs[0].vAuditor.length != 0;
        uint256 m = k.t.legs.length;
        bytes memory out = _outBytes(k);
        assertEq(_slice(st, 0, 672), head, "the header and payId");
        uint256 off = 672;
        bytes32[] memory who = new bytes32[](m + 2 + (aud_ ? 1 : 0));
        (who[0], who[who.length - 1]) = (k.t.fromUA, k.a.secondAuditorUA);
        for (uint256 j; j < m; ++j) {
            who[1 + j] = k.t.legs[j].ua;
        }
        if (aud_) who[1 + m] = k.a.auditorUA;
        for (uint256 i; i < who.length; ++i) {
            assertEq(_slice(st, off, PqzCt.PK), _keyIn(t, who[i]), "pk_f, pk_j, [pk_a], pk_c");
            off += PqzCt.PK;
        }
        assertEq(_slice(st, off, PqzCt.CT), _sumRange(_acc(k.t.fromUA), k.t.fromUA, 0, 0, 1000), "T");
        assertEq(_slice(st, off + PqzCt.CT, st.length - off - PqzCt.CT), out, "u, v, v_f, [v_a], v_c, [u_f]");
        if (k.a.uFrom.length == 0) assertEq(st.length, PqzSet.multiAud2Len(m, aud_), "the generated length");
        else assertEq(st.length, aud_ ? PqzSet.STMT_AUD2_SPLIT1 : PqzSet.STMT_AUD2_SPLIT0, "the generated length");
    }

    function _keyIn(NormalPqzToken t, bytes32 ua) internal view returns (bytes memory) {
        address p;
        if (t.pqzVerifyConfig().pqzVerifyMode == PqzCore.OFFCHAIN) (p,,) = reg.pqzScopedKeyAt(ua, address(t), 0);
        else (, p) = reg.recordOf(ua);
        return _slice(p.code, 1, PqzCt.PK);
    }

    function _record(NormalPqzToken t, Pay memory k, bytes32 ref, Before memory b) internal view {
        IPqzSecondAuditor q = _second(address(t));
        IPqzSecondAuditor.SecondAuditorRecord memory r = q.secondAuditorOf(ref);
        bool aud_ = k.t.legs[0].vAuditor.length != 0;
        bool open = k.a.uFrom.length != 0;
        assertEq(r.secondAuditorUA, k.a.secondAuditorUA);
        assertEq(r.index, b.list, "the place in C's list");
        assertEq(q.secondAuditorEntryAt(k.a.secondAuditorUA, b.list), ref);
        assertEq(q.secondAuditorEntryCount(k.a.secondAuditorUA), b.list + 1);
        assertEq(r.stateCopy, aud_);
        assertFalse(r.pool);
        assertEq(r.legs, k.t.legs.length);
        assertEq(r.form, open ? 2 : 1);
        assertEq(r.landedBlock, block.number);
        assertEq(r.payId, k.a.payId);
        assertEq(r.keyVersion, k.a.secondAuditorKeyVersion);
        assertEq(r.split, _oneBlob(k) > ONE_BLOB, "two blobs by the length alone");
        assertEq(r.other != address(0), r.split);
        assertEq(
            t.pqzDebitRecord(k.t.fromUA, t.pqzAccount(k.t.fromUA, 0).sendCounter - 1).proofHash,
            keccak256(P18),
            "SAU-0076"
        );
        _stored(t, k, ref, r);
        for (uint256 j; j < k.t.legs.length; ++j) {
            _leg(t, k, ref, r, j, b.n[j]);
        }
        assertEq(t.transferEntry(ref).length + t.pqzEntryBlob(ref).length, 0, "no built reader has it");
        assertEq(t.auditorUAOf(ref), t.auditorUA(), "the state's auditor's record as built");
        assertEq(
            t.pqzAcc(k.t.fromUA, 0), bytes.concat(open ? k.a.uFrom : k.t.u[0], k.t.vFrom), "the sender's reference"
        );
    }

    /// The blobs byte for byte, and `R2` whole again from either shape.
    function _stored(NormalPqzToken t, Pay memory k, bytes32 ref, IPqzSecondAuditor.SecondAuditorRecord memory r)
        internal
        view
    {
        IPqzSecondAuditor q = _second(address(t));
        _blobs(t, k, ref, r.split);
        bytes memory r2 = _r2(k);
        assertEq(q.secondAuditorCiphertextHash(ref), keccak256(r2), "keccak(R2)");
        assertEq(
            q.secondAuditorEntry(ref),
            k.a.recordMode == FULL ? r2 : abi.encodePacked(keccak256(r2), k.t.salt, k.t.sealedMemo),
            "R2, or its hash and the memo"
        );
    }

    function _blobs(NormalPqzToken t, Pay memory k, bytes32 ref, bool split) internal view {
        (bytes memory main, bytes memory other) = _second(address(t)).secondAuditorEntryBlob(ref);
        bool aud_ = k.t.legs[0].vAuditor.length != 0;
        uint256 h = split ? (k.t.u.length + 1) / 2 : k.t.u.length;
        uint256 mh = split ? h * _groupLegs(aud_) : k.t.legs.length;
        assertEq(main, bytes.concat(_ownBytes(k, h, mh), _tail(t, k, 0, mh, aud_)), "the main blob");
        bytes memory rest;
        if (split) {
            uint256 m = k.t.legs.length;
            rest = bytes.concat(_uBytes(k, h, k.t.u.length), _legBytes(k, mh, m));
            rest = bytes.concat(rest, _tail(t, k, mh, m, aud_));
        }
        assertEq(other, rest, "the other blob");
    }

    /// The main blob before its versions: the salt, `h` groups, `mh` legs, the sender's part and the `ownTag`.
    function _ownBytes(Pay memory k, uint256 h, uint256 mh) internal pure returns (bytes memory r) {
        r = bytes.concat(k.t.salt, _uBytes(k, 0, h), _legBytes(k, 0, mh));
        if (k.a.uFrom.length != 0) r = bytes.concat(r, _packed(k.a.uFrom));
        return bytes.concat(r, _packed(k.t.vFrom), _openingBytes(k), k.t.ownTag);
    }

    /// The versions of legs `j` to `j1`, the state's auditor's, C's; the origin; the marked count.
    function _tail(NormalPqzToken t, Pay memory k, uint256 j, uint256 j1, bool aud_)
        internal
        view
        returns (bytes memory r)
    {
        bytes memory origin =
            abi.encodePacked(k.t.fromUA, uint64(t.pqzAccount(k.t.fromUA, 0).sendCounter - 1), uint8(1));
        uint256 n = j1 - j + (aud_ ? 2 : 1);
        r = new bytes(8 * (n - 1)); // every other version of these tests is 0
        return bytes.concat(r, bytes8(k.a.secondAuditorKeyVersion), origin, bytes1(uint8(0x80 | n)));
    }

    function _leg(
        NormalPqzToken t,
        Pay memory k,
        bytes32 ref,
        IPqzSecondAuditor.SecondAuditorRecord memory r,
        uint256 j,
        uint64 slot
    ) internal view {
        IPqzSecondAuditor.SecondAuditorLeg memory l = _second(address(t)).secondAuditorLeg(ref, j);
        IPqzToken.PqzLeg memory w = k.t.legs[j];
        bool aud_ = w.vAuditor.length != 0;
        uint256 g = j / _groupLegs(aud_);
        assertEq(l.ua, w.ua);
        assertEq(l.u, _packed(k.t.u[g]), "the group's u");
        assertEq(l.v, _packed(w.v));
        assertEq(l.vAuditor, aud_ ? _packed(w.vAuditor) : bytes(""));
        assertEq(l.vSecondAuditor, _packed(k.a.vSecondAuditor[j]), "C's copy");
        assertEq(l.opening, _oBytes(k.a.openingTo));
        assertEq(l.openingAuditor, _oBytes(k.a.openingAuditor));
        assertEq(l.openingSecondAuditor, _oBytes(k.a.openingSecondAuditor));
        assertEq(l.secondAuditorKeyVersion, k.a.secondAuditorKeyVersion);
        assertEq(t.pqzPendingCt(w.ua, 0, slot), bytes.concat(k.t.u[g], w.v), "the credit (u_g, v_j)");
        address at = address(uint160(t.pqzPending(w.ua, 0, slot) >> 96));
        assertEq(at, r.split && g >= (k.t.u.length + 1) / 2 ? r.other : r.blob, "one blob holds the leg and its u");
    }
}

contract PqzSecondAuditorTest is PqzSecondAuditorBase {
    function setUp() public {
        _up();
    }

    function _on8(uint256 m, bool aud_, uint8 mode) internal returns (bytes32) {
        accOf[alice] = ""; // the client's `acc` is read by `T` below; every shape starts from the one shield
        Pay memory k = _payC(address(tok8), alice, m, aud_, mode, 100 * m + (aud_ ? 10 : 0) + mode);
        k.t.beneficiaryUA = carol;
        return _lands(tok8, k);
    }

    // ------------------------------------------------------------------ the landings (rows 8, 16; SAU-0078)

    /// Every shape in both record modes; eight payees with both auditors take two blobs where one does not hold them.
    function test_everyShapeLands() public {
        uint256 id = vm.snapshotState();
        for (uint256 m = 1; m <= 8; m *= 2) {
            for (uint8 i; i < 4; ++i) {
                _on8(m, i & 1 != 0, i >> 1);
                vm.revertToState(id);
            }
        }
    }

    /// The one shape past a blob does so at three sets of four: which one is by the lengths, SAU-0078's table.
    function test_eightWithBothIsTheSplitForm() public {
        _on8(8, true, FULL);
        bytes32 ref = _second(address(tok8)).secondAuditorEntryAt(cAud, 0);
        bool one = keccak256(bytes(PqzSet.NAME)) == keccak256("n2304-kmax4096");
        assertEq(_second(address(tok8)).secondAuditorOf(ref).split, !one);
    }

    /// The bound flips the shape by the length alone, one byte at a time; the first half has the odd group.
    function test_theSplitPoint() public pure {
        for (uint256 g = 1; g <= 4; ++g) {
            assertEq(PqzSecondAuditorStore.mainGroups(g, PqzCore.PQZ_BLOB_MAX, PqzCore.PQZ_BLOB_MAX), g);
            assertEq(PqzSecondAuditorStore.mainGroups(g, PqzCore.PQZ_BLOB_MAX + 1, PqzCore.PQZ_BLOB_MAX), (g + 1) / 2);
        }
        assertEq(PqzCore.PQZ_BLOB_MAX, ONE_BLOB);
    }

    /// The creation of each blob fails, its address taken: the payment is refused whole. Control: the next address taken.
    function test_aBlobThatIsNotCreated_nothingIsWritten() public {
        Pay memory k = _payC(address(tok8), alice, 8, true, FULL, 5);
        uint64 n = vm.getNonce(address(tok8));
        uint256 blobs = _oneBlob(k) > ONE_BLOB ? 2 : 1;
        for (uint256 i; i <= blobs; ++i) {
            address at = vm.computeCreateAddress(address(tok8), n + i);
            vm.etch(at, hex"00");
            if (i < blobs) vm.expectRevert(SSTORE2.SSTORE2WriteFailed.selector);
            _sendC(address(tok8), k);
            vm.etch(at, "");
            assertEq(_second(address(tok8)).secondAuditorEntryCount(cAud), i < blobs ? 0 : 1);
            assertEq(tok8.pqzAccount(alice, 0).sendCounter, i < blobs ? 0 : 1);
            assertEq(tok8.pqzAccount(payee[7], 0).pendingCount, i < blobs ? 0 : 1);
        }
    }

    // ------------------------------------------------------------------ the payee cap (SAU-0022)

    function _over(uint256 m, uint256 cap) internal pure returns (bytes memory) {
        return abi.encodeWithSelector(IPqzSecondAuditor.SecondAuditorPayeesOverCap.selector, m, cap);
    }

    function test_theCapOfARelease() public {
        assertEq(_second(address(tok)).secondAuditorBothMaxPayees(), 4, "the default");
        assertEq(_second(address(tok8)).secondAuditorBothMaxPayees(), 8);
        Pay memory k = _payC(address(tok), alice, 8, true, FULL, 1);
        _refuseC(address(tok), k, _over(8, 4));
        k.a.secondAuditorUA = bytes32(uint256(5)); // no such UA
        k.t.legs[7].ua = bytes32(uint256(6));
        _refuseC(address(tok), k, _over(8, 4)); // before any key is read
        vm.expectRevert(_over(8, 4));
        _second(address(tok)).transferSecondAuditorStatement(k.t, k.a, "", 0);
        _sendC(address(tok), _payC(address(tok), alice, 8, false, FULL, 2));
        _sendC(address(tok), _payC(address(tok), alice, 4, true, FULL, 3));
    }

    /// Both releases build one statement for one payment, but for the token's own address and what it signs into the binding.
    function test_theCapChangesNoStatement() public view {
        Pay memory k = _payC(address(tok), alice, 4, true, FULL, 1);
        bytes memory a_ = _second(address(tok)).transferSecondAuditorStatement(k.t, k.a, "", 0);
        bytes memory b_ = _second(address(tok8)).transferSecondAuditorStatement(k.t, k.a, "", 0);
        assertEq(bytes32(_slice(a_, 96, 32)), bytes32(uint256(uint160(address(tok)))));
        assertEq(_slice(a_, 128, a_.length - 128), _slice(b_, 128, b_.length - 128));
    }

    /// 1, 2, 4 and 8 deploy and answer; anything else is refused by name. No module or library knows the value.
    function test_theCapAtTheDeployment() public {
        address[] memory ms = Catalogue.modulesOn(factory, IOpenFactory.TokenKind.NORMAL_PQZ, env_);
        for (uint256 v; v <= 17; ++v) {
            bytes memory args = kindImplArgs(4, ms, "", v);
            bool ok = v == 1 || v == 2 || v == 4 || v == 8;
            if (!ok) {
                vm.expectRevert(abi.encodeWithSelector(NormalPqzToken.SecondAuditorBothMaxPayeesInvalid.selector, v));
            }
            NormalPqzToken t = new NormalPqzToken(address(factory), args);
            if (!ok) continue;
            assertEq(_second(address(t)).secondAuditorBothMaxPayees(), v);
            assertEq(abi.encode(ITokenModules(address(t)).modules()), abi.encode(ms), "the same modules");
        }
        assertEq(abi.encode(tok.modules()), abi.encode(tok8.modules()), "one set of modules for four and eight");
    }

    // ------------------------------------------------------------------ C and its key (rows 5, 6)

    function _err(bytes4 e, bytes32 ua) internal pure returns (bytes memory) {
        return abi.encodeWithSelector(e, ua);
    }

    function test_cIsAParty_refused() public {
        bytes32[4] memory who = [alice, bob, payee[1], aud];
        for (uint256 i; i < 4; ++i) {
            Pay memory k = _payC(address(tok), alice, 2, true, FULL, i);
            k.a.secondAuditorUA = who[i];
            _refuseC(address(tok), k, _err(IPqzSecondAuditor.SecondAuditorAsParty.selector, who[i]));
        }
        Pay memory c = _payC(address(tok), alice, 2, true, FULL, 9);
        c.t.beneficiaryUA = cAud; // a fee's receiver is no party of the amounts
        _sendC(address(tok), c);
        c = _payC(address(tok), alice, 2, false, FULL, 10);
        c.a.secondAuditorUA = aud; // the state's auditor as C, not named as the auditor
        _sendC(address(tok), c);
        assertEq(_second(address(tok)).secondAuditorEntryCount(aud), 1);
    }

    function test_cKey() public {
        Pay memory k = _payC(address(tok), alice, 1, true, FULL, 1);
        k.a.secondAuditorUA = 0;
        _refuseC(address(tok), k, abi.encodeWithSelector(IPqzSecondAuditor.SecondAuditorRequired.selector));
        bytes32 none = _mldsaUA(200);
        k.a.secondAuditorUA = none;
        _refuseC(address(tok), k, _err(IPqzSecondAuditor.SecondAuditorKeyMissing.selector, none));
        bytes32 unproven = UACall.register(
            reg, UAKinds.MLDSA65, _mlPk(201), UACall.attrs(_pk(201), keccak256(hex"ab"), ""), new bytes(ML65_SIG), ""
        );
        k.a.secondAuditorUA = unproven;
        _refuseC(address(tok), k, _err(IPqzSecondAuditor.SecondAuditorKeyMissing.selector, unproven));

        k.a.secondAuditorUA = cAud;
        _moved(k, 1, 0);
        bytes memory pop = "popC";
        reg.setPqzKey(cAud, 1, _pk(202), keccak256(pop), UACall.sig(new bytes(ML65_SIG)));
        reg.storePqzPop(cAud, 1, pop);
        _moved(k, 0, 1);
        _moved(k, 2, 1);
        k.a.secondAuditorKeyVersion = 1;
        bytes32 ref = _sendC(address(tok), k);
        assertEq(_second(address(tok)).secondAuditorOf(ref).keyVersion, 1);
        assertEq(_second(address(tok)).secondAuditorLeg(ref, 0).secondAuditorKeyVersion, 1);
    }

    function _moved(Pay memory k, uint64 signed, uint64 current) internal {
        k.a.secondAuditorKeyVersion = signed;
        _refuseC(
            address(tok),
            k,
            abi.encodeWithSelector(IPqzSecondAuditor.SecondAuditorKeyMoved.selector, cAud, signed, current)
        );
    }

    /// C's key bytes are those of the sender, a payee or the state's auditor under another UA.
    function test_cKeyBytesOfAParty_refused() public {
        bytes32[4] memory who = [alice, bob, payee[1], aud];
        for (uint256 i; i < 4; ++i) {
            (uint64 v, address p, bytes32 h, bool proven) = reg.pqzKeyOf(who[i]);
            vm.mockCall(address(reg), abi.encodeCall(IUARegistry.pqzKeyOf, (cAud)), abi.encode(v, p, h, proven));
            _refuseC(
                address(tok), _payC(address(tok), alice, 2, true, FULL, i), _err(IPqzToken.KeyReused.selector, cAud)
            );
        }
        _sendC(address(tok), _payC(address(tok), alice, 2, false, FULL, 9)); // the auditor's bytes, the auditor not in it
    }

    /// SAU-0004's order: C's name, key, version and place, then the state's auditor, then the proof.
    function test_theOrderOfTheChecks() public {
        _mockOp(18, 0);
        Pay memory k = _payC(address(tok), alice, 2, true, FULL, 1);
        k.a.auditorUA = payee[7]; // no auditor of the token
        k.t.legs[1].ua = cAud;
        k.a.secondAuditorKeyVersion = 1;
        bytes32 none = _mldsaUA(200);
        k.a.secondAuditorUA = none;
        _refuseC(address(tok), k, _err(IPqzSecondAuditor.SecondAuditorKeyMissing.selector, none));
        k.a.secondAuditorUA = cAud;
        _moved(k, 1, 0);
        k.a.secondAuditorKeyVersion = 0;
        _refuseC(address(tok), k, _err(IPqzSecondAuditor.SecondAuditorAsParty.selector, cAud));
        k.t.legs[1].ua = payee[1];
        _refuseC(address(tok), k, abi.encodeWithSelector(IConfidentialToken.AuditorNotListed.selector, payee[7]));
        k.a.auditorUA = aud;
        _refuseC(address(tok), k, abi.encodeWithSelector(IPqzToken.ProofRejected.selector));
        _mockOp(18, 1);
        _sendC(address(tok), k);
    }

    // ------------------------------------------------------------------ the modes (rows 8, 16, 21)

    function test_auditorModes() public {
        aMode = uint8(ZetherTypes.AuditorMode.FULL);
        NormalPqzToken full = _newToken("full");
        aMode = uint8(ZetherTypes.AuditorMode.NONE);
        NormalPqzToken none = _newToken("none");
        _refuseC(
            address(full), _payC(address(full), alice, 2, false, FULL, 1), _sel(IPqzToken.AuditorRequired.selector)
        );
        _sendC(address(full), _payC(address(full), alice, 2, true, FULL, 2));
        _refuseC(
            address(none), _payC(address(none), alice, 2, true, FULL, 3), _sel(IPqzToken.AuditorForbidden.selector)
        );
        _sendC(address(none), _payC(address(none), alice, 2, false, FULL, 4));
        for (uint256 i; i < 3; ++i) {
            Pay memory k = _payC(address(tok), alice, 2, false, FULL, 5);
            if (i == 0) k.a.auditorUA = aud;
            else if (i == 1) k.a.auditorKeyVersion = 1;
            else k.a.auditorCheck = 1;
            _refuseC(address(tok), k, _sel(IPqzToken.AuditorForbidden.selector));
        }
        _sendC(address(tok), _payC(address(tok), alice, 2, false, FULL, 5));
    }

    function _sel(bytes4 e) internal pure returns (bytes memory) {
        return abi.encodeWithSelector(e);
    }

    function test_recordMode() public {
        dMode = uint8(ZetherTypes.DisclosureMode.COMPACT);
        NormalPqzToken c = _newToken("compact");
        _refuseC(address(c), _payC(address(c), alice, 1, true, FULL, 1), _mode(1));
        bytes32 ref = _sendC(address(c), _payC(address(c), alice, 1, true, HASH, 1));
        assertEq(_second(address(c)).secondAuditorEntry(ref).length, 32 + 16 + 42);
        Pay memory k = _payC(address(tok), alice, 1, true, FULL, 1);
        k.a.recordMode = 2;
        _refuseC(address(tok), k, _mode(2));
        k.a.recordMode = HASH; // the memo is the commit-reveal record's
        _refuseC(address(tok), k, abi.encodeWithSelector(IPqzToken.BadPayload.selector, 0));
    }

    function _mode(uint8 m) internal pure returns (bytes memory) {
        return abi.encodeWithSelector(IPqzSecondAuditor.RecordModeUnsupported.selector, m);
    }

    /// SAU-0003: one payee has no decoys, on a token whose `minDecoyFee` is not 0 too; several pay it as the built transfer.
    function test_onePayee_noDecoyFee() public {
        minDecoy = 2;
        NormalPqzToken t = _newToken("decoys");
        _shieldOn(t, alice, 1000);
        Pay memory k = _payC(address(t), alice, 1, true, FULL, 1);
        k.t.decoyFee = 2;
        _refuseC(address(t), k, abi.encodeWithSelector(IPqzToken.DecoyFeeOutOfRange.selector, 2, 0));
        k.t.decoyFee = 0;
        _sendC(address(t), k);
        k = _payC(address(t), alice, 2, true, FULL, 2);
        _refuseC(address(t), k, abi.encodeWithSelector(IPqzToken.DecoyFeeOutOfRange.selector, 0, 2));
        k.t.decoyFee = 2;
        (k.t.beneficiaryUA, k.t.shieldIn) = (carol, 10);
        _public(t, address(this), 10 * SCALE);
        _sendC(address(t), k);
        assertEq(t.balanceOfUA(bob), 2 * SCALE);
        assertEq(t.balanceOfUA(payee[1]), 2 * SCALE);
        assertEq(t.balanceOfUA(carol), FEE * SCALE);
        assertEq(t.totalShielded(), 1000 + 10 - 4 - FEE);
    }

    // ------------------------------------------------------------------ the fields

    function test_fields_refused() public {
        for (uint256 i; i < 13; ++i) {
            Pay memory k = _payC(address(tok), alice, 2, true, FULL, 1);
            bytes memory err = abi.encodeWithSelector(IPqzToken.BadPayload.selector, 1);
            if (i == 0) k.a.vSecondAuditor = new bytes[](1);
            else if (i == 1) k.a.vSecondAuditor[1] = hex"00";
            else if (i == 2) k.t.legs[1].vAuditor = hex"00";
            else if (i == 3) k.t.legs[1].v = hex"00";
            else if (i == 4) k.t.u[0] = hex"00";
            else if (i == 5) k.t.vFrom = hex"00";
            else if (i == 6) k.t.sealedMemo = hex"00";
            else if (i == 7) k.a.uFrom = hex"00"; // the opening token's fields on a token without it
            else if (i == 8) k.a.openingTo.mlkemCt = hex"00";
            else if (i == 9) (k.a.openingAuditor.x25519Eph, err) = (bytes32(uint256(1)), _bad(0));
            else if (i == 10) (k.a.openingSecondAuditor.sealedSeed, err) = (hex"00", _bad(0));
            else if (i == 11) (k.a.vSecondAuditor[1][0], err) = (0xff, _sel(IPqzToken.NonCanonical.selector));
            else (k.t.u[0], err) = (new bytes(PqzCt.PK), _sel(IPqzToken.ZeroU.selector));
            _refuseC(address(tok), k, err);
        }
        Pay memory c = _payC(address(tok), alice, 2, true, FULL, 1);
        c.t.legs = new IPqzToken.PqzLeg[](3);
        _refuseC(address(tok), c, abi.encodeWithSelector(IPqzToken.BadRecipientCount.selector, 3));
        c = _payC(address(tok), alice, 2, true, FULL, 1);
        c.t.legs[1].ua = bob;
        _refuseC(address(tok), c, _err(IPqzToken.DuplicateRecipient.selector, bob));
        c.t.legs[1].ua = alice;
        _refuseC(address(tok), c, _sel(IPqzToken.SelfTransfer.selector));
        _sendC(address(tok), _payC(address(tok), alice, 2, true, FULL, 1));
    }

    function _bad(uint256 n) internal pure returns (bytes memory) {
        return abi.encodeWithSelector(IPqzToken.BadPayload.selector, n);
    }

    // ------------------------------------------------------------------ what the payer signs (rows 2, 7)

    /// The digest is the client's own; a direct call copied with one field changed is refused. The four words of the struct that
    /// this form adds are in the digest alone or in it and the statement, so each is changed with the rest of the call kept.
    function test_direct_changedField_refused() public {
        Pay memory k = _payC(address(tok), alice, 2, true, FULL, 1);
        bytes memory st = _second(address(tok)).transferSecondAuditorStatement(k.t, k.a, "", 0);
        bytes32 d = _digest2(address(tok), st, keccak256(P18), k.a);
        _only(d);
        bytes memory no = _sel(IPqzToken.AuthRejected.selector);
        k.a.secondAuditorUA = payee[7];
        _refuseC(address(tok), k, no);
        k.a.secondAuditorUA = cAud;
        k.a.payId = 0;
        _refuseC(address(tok), k, no);
        k.a.payId = bytes32(uint256(1));
        _refuseC(address(tok), k, no);
        k = _payC(address(tok), alice, 2, true, HASH, 1);
        _refuseC(address(tok), k, no);
        k = _payC(address(tok), alice, 2, true, FULL, 1);
        k.t.vFrom[7] ^= 0x01;
        _refuseC(address(tok), k, no);
        k.t.vFrom[7] ^= 0x01;
        vm.expectRevert(no);
        _second(address(tok)).mtxConfidentialTransferSecondAuditor(k.t, k.a, hex"01", _pqAuth(), "", noVerdict());
        _sendC(address(tok), k);
    }

    /// Each word of the struct alone: a registry that takes the digest with that one word changed takes no payment.
    function test_eachAddedWordIsSigned() public {
        for (uint256 i; i < 4; ++i) {
            Pay memory k = _payC(address(tok), alice, 1, false, FULL, 1);
            bytes memory st = _second(address(tok)).transferSecondAuditorStatement(k.t, k.a, "", 0);
            IPqzSecondAuditor.PqzSecondAuditorArgs memory b =
                abi.decode(abi.encode(k.a), (IPqzSecondAuditor.PqzSecondAuditorArgs));
            if (i == 0) b.secondAuditorUA = payee[7];
            else if (i == 1) b.secondAuditorKeyVersion = 1;
            else if (i == 2) b.payId = 0;
            else b.recordMode = HASH;
            _only(_digest2(address(tok), st, keccak256(P18), b));
            _refuseC(address(tok), k, _sel(IPqzToken.AuthRejected.selector));
            _only(_digest2(address(tok), st, keccak256(P18), k.a));
            _sendC(address(tok), k);
        }
    }

    /// A signature over the built struct at this entry, and one over this struct at the built entry.
    function test_separation() public {
        Pay memory k = _payC(address(tok), alice, 2, false, FULL, 1);
        bytes memory st = _second(address(tok)).transferSecondAuditorStatement(k.t, k.a, "", 0);
        bytes32[3] memory none;
        _only(this.builtDigest(bytes.concat(bytes1(uint8(18)), bytes4(uint32(st.length)), st), st.length, none));
        _refuseC(address(tok), k, _sel(IPqzToken.AuthRejected.selector));
        bytes memory bt = tok.transferStatement(k.t, 0, 0, 0, 0);
        _only(_digest2(address(tok), bt, keccak256(P18), k.a));
        vm.expectRevert(IPqzToken.AuthRejected.selector);
        tok.mtxConfidentialTransfer(k.t, 0, 0, 0, P18, _pqAuth(), "", noVerdict());
        _only(this.builtDigest(bytes.concat(bytes1(uint8(7)), bytes4(uint32(bt.length)), bt), bt.length, none));
        tok.mtxConfidentialTransfer(k.t, 0, 0, 0, P18, _pqAuth(), "", noVerdict());
        _mockOp(18, 0); // no built op stands in for it
        k = _payC(address(tok), alice, 2, false, FULL, 2);
        vm.clearMockedCalls();
        _mockSelfTest();
        for (uint8 op = 1; op <= 7; ++op) {
            if (op != 6) _mockOp(op, 1);
        }
        _mockOp(18, 0);
        _mockMlDsa();
        _refuseC(address(tok), k, _sel(IPqzToken.ProofRejected.selector));
    }

    function builtDigest(bytes memory buf, uint256 len, bytes32[3] memory words) external view returns (bytes32) {
        return PqzCore.authDigest(buf, len, keccak256(P18), words, _domainOf(address(tok)));
    }

    // ------------------------------------------------------------------ relayed (row 7)

    uint256 internal constant KEY = 0xA11CE;
    address internal constant RELAYER = address(0xBEEF);

    bytes32 internal constant UA_TH = keccak256(
        "UAPqzTransferSecondAuditor(bytes32 from,PqzMultiArgs args,PqzSecondAuditorArgs second,bytes proof,bytes accHint,uint256 batch,uint256 nonce,uint256 validUntil,uint32 mode,address relayer,uint256 fee,address feeRecipient)PqzLeg(bytes32 ua,bytes v,bytes vAuditor)PqzMultiArgs(uint64 p,uint256 validUntilBlock,uint256 shieldIn,bytes32 fromUA,uint64 keyVersion,bytes32 beneficiaryUA,uint256 decoyFee,bytes16 salt,bytes32 ownTag,bytes[] u,PqzLeg[] legs,bytes vFrom,bytes sealedMemo)PqzOpening(bytes mlkemCt,bytes32 x25519Eph,bytes sealedSeed)PqzSecondAuditorArgs(bytes32 auditorUA,uint64 auditorKeyVersion,uint8 auditorCheck,bytes32 secondAuditorUA,uint64 secondAuditorKeyVersion,bytes[] vSecondAuditor,bytes uFrom,PqzOpening openingTo,PqzOpening openingAuditor,PqzOpening openingSecondAuditor,bytes32 payId,uint8 recordMode)"
    );
    bytes32 internal constant ARGS2_TH = keccak256(
        "PqzSecondAuditorArgs(bytes32 auditorUA,uint64 auditorKeyVersion,uint8 auditorCheck,bytes32 secondAuditorUA,uint64 secondAuditorKeyVersion,bytes[] vSecondAuditor,bytes uFrom,PqzOpening openingTo,PqzOpening openingAuditor,PqzOpening openingSecondAuditor,bytes32 payId,uint8 recordMode)PqzOpening(bytes mlkemCt,bytes32 x25519Eph,bytes sealedSeed)"
    );

    function _hash2(IPqzSecondAuditor.PqzSecondAuditorArgs memory a_) internal pure returns (bytes32) {
        bytes memory vs;
        for (uint256 j; j < a_.vSecondAuditor.length; ++j) {
            vs = bytes.concat(vs, keccak256(a_.vSecondAuditor[j]));
        }
        return keccak256(
            bytes.concat(
                abi.encode(ARGS2_TH, a_.auditorUA, a_.auditorKeyVersion, a_.auditorCheck),
                abi.encode(a_.secondAuditorUA, a_.secondAuditorKeyVersion, keccak256(vs), keccak256(a_.uFrom)),
                abi.encode(_hashO(a_.openingTo), _hashO(a_.openingAuditor), _hashO(a_.openingSecondAuditor)),
                abi.encode(a_.payId, a_.recordMode)
            )
        );
    }

    /// The wallet's signature over the envelope; `relayer` and `feeRecipient` as the digest has them (unbound: 0).
    function _signed(MetaTxLib.UAEnvelope memory e, Pay memory k) internal view returns (IUARegistry.UASig memory s) {
        bytes32 h = keccak256(
            bytes.concat(
                abi.encode(UA_TH, e.from, _hashM(k.t), _hash2(k.a), keccak256(P18), keccak256("")),
                abi.encode(e.batch, e.nonce, e.validUntil, e.mode, address(0), e.fee, address(0))
            )
        );
        (uint8 v, bytes32 r, bytes32 x) =
            vm.sign(KEY, keccak256(abi.encodePacked(hex"1901", _domainOf(address(tok)), h)));
        s.signature = abi.encodePacked(r, x, v);
    }

    function _relay(MetaTxLib.UAEnvelope memory e, Pay memory k, IUARegistry.UASig memory s, bytes4 err)
        internal
        returns (bytes32)
    {
        vm.prank(RELAYER);
        if (err != 0) vm.expectRevert(err);
        return IPqzSecondAuditorSigned(address(tok))
            .mtxConfidentialTransferSecondAuditor(e, k.t, k.a, P18, _pqAuth(), "", s, noVerdict());
    }

    /// The signed entry: the wallet's digest with an unbound relayer and fee recipient, each field of the payment and C's in it,
    /// and the statement bound to the envelope.
    function test_signedEntry_andItsFields() public {
        MetaTxLib.UAEnvelope memory e;
        (e.from, e.batch, e.validUntil) = (MetaTxLib.pad(vm.addr(KEY)), 7, block.timestamp + 300);
        (e.relayer, e.feeRecipient) = (address(0xD1), address(0xD2)); // unbound: the digest reads neither
        Pay memory k = _payC(address(tok), alice, 2, true, FULL, 1);
        IUARegistry.UASig memory s = _signed(e, k);
        bytes4 no = IMetaTx.MetaTxBadSignature.selector;
        for (uint256 i; i < 8; ++i) {
            Pay memory c = _payC(address(tok), alice, 2, true, FULL, 1);
            if (i == 0) c.a.secondAuditorUA = payee[7];
            else if (i == 1) c.a.secondAuditorKeyVersion = 1;
            else if (i == 2) c.a.payId = 0;
            else if (i == 3) c.a.recordMode = HASH;
            else if (i == 4) c.a.vSecondAuditor[1][7] ^= 0x01;
            else if (i == 5) c.a.auditorCheck = 1;
            else if (i == 6) c.t.vFrom[7] ^= 0x01;
            else c.a.openingSecondAuditor.x25519Eph = bytes32(uint256(1));
            _relay(e, c, s, no);
        }
        bytes32 binding = tok.envelopeBinding(
            MetaTxLib.UAMetaTransaction(
                e.from, "", e.batch, e.nonce, e.validUntil, e.mode, e.relayer, e.fee, e.feeRecipient
            )
        );
        bytes memory st = _second(address(tok)).transferSecondAuditorStatement(k.t, k.a, "", binding);
        assertEq(bytes32(_slice(st, 544, 32)), _relayed(binding, ZetherTypes.TransferMode.BUNDLE), "the envelope's");
        vm.expectCall(PQZ, abi.encodePacked(uint8(18), uint32(st.length), st, P18));
        Before memory b = _before(tok, k);
        _record(tok, k, _relay(e, k, s, 0), b);
        assertEq(tok.mtxNonce(e.from, 7), 1);
    }

    /// The generic path at fee 0 and at a fee; the entry and its signed twin in no batch.
    function test_executeAndBatch() public {
        MetaTxLib.UAMetaTransaction memory m;
        m.from = MetaTxLib.pad(vm.addr(KEY));
        m.validUntil = block.timestamp + 300;
        Pay memory k = _payC(address(tok), alice, 2, true, FULL, 1);
        m.data = abi.encodeCall(
            IPqzSecondAuditor.mtxConfidentialTransferSecondAuditor, (k.t, k.a, P18, _pqAuth(), "", noVerdict())
        );
        tok.mtxExecute(m, _uSig(m));
        assertEq(_second(address(tok)).secondAuditorEntryCount(cAud), 1);
        MetaTxLib.UAMetaTransaction[] memory ms = new MetaTxLib.UAMetaTransaction[](1);
        IUARegistry.UASig[] memory ss = new IUARegistry.UASig[](1);
        k = _payC(address(tok), alice, 2, true, FULL, 2);
        m.nonce = 1;
        m.data = abi.encodeCall(
            IPqzSecondAuditor.mtxConfidentialTransferSecondAuditor, (k.t, k.a, P18, _pqAuth(), "", noVerdict())
        );
        (ms[0], ss[0]) = (m, _uSig(m));
        vm.expectRevert(
            abi.encodeWithSelector(
                IMetaTx.MtxNotBatchable.selector, IPqzSecondAuditor.mtxConfidentialTransferSecondAuditor.selector
            )
        );
        tok.mtxBatch(ms, ss);
        _public(tok, vm.addr(KEY), 5);
        (m.mode, m.fee) = (MetaTxLib.MODE_FEE_FIXED, 5);
        IUARegistry.UASig memory s = _uSig(m);
        vm.prank(RELAYER);
        tok.mtxExecute(m, s);
        assertEq(tok.balanceOf(RELAYER), 5);
        MetaTxLib.UAEnvelope memory e;
        m.data = abi.encodeCall(
            IPqzSecondAuditorSigned.mtxConfidentialTransferSecondAuditor,
            (e, k.t, k.a, P18, _pqAuth(), "", _pqAuth(), noVerdict())
        );
        (m.nonce, m.mode, m.fee) = (2, 0, 0);
        s = _uSig(m);
        vm.expectRevert(
            abi.encodeWithSelector(
                IMetaTx.MtxSelectorNotAllowed.selector,
                IPqzSecondAuditorSigned.mtxConfidentialTransferSecondAuditor.selector
            )
        );
        tok.mtxExecute(m, s);
    }

    function _uSig(MetaTxLib.UAMetaTransaction memory u) internal view returns (IUARegistry.UASig memory s) {
        (uint8 v, bytes32 r, bytes32 x) = vm.sign(KEY, tok.mtxDigest(u));
        s.signature = abi.encodePacked(r, x, v);
    }
}

/// @notice The same entry on `OFFCHAIN` tokens: with the opening form 2 (SAU-0023), without it form 1; the verdict is the proof's.
contract PqzSecondAuditorOffchainTest is PqzSecondAuditorBase {
    NormalPqzToken internal op;
    NormalPqzToken internal plain;

    function setUp() public {
        vm.pauseGasMetering();
        _offStack();
        _kit();
        op = _off(true, "second-open");
        plain = _off(false, "second-plain");
        vm.mockCall(PQZ, bytes(hex"12"), abi.encode(uint256(0))); // no precompile here
    }

    function _landsBy(NormalPqzToken t, Pay memory k) internal {
        bytes memory st = _second(address(t)).transferSecondAuditorStatement(k.t, k.a, "", 0);
        bytes32 bind = keccak256(abi.encode(keccak256("SCAAS-PQZ-DIRECT-MODE-VF-V1"), k.a.recordMode, uint256(0)));
        _statement(t, k, st, _head(address(t), k, bind, 0));
        _only(_digest2(address(t), st, keccak256(P18), k.a));
        Before memory b = _before(t, k);
        IPqzToken.PqzSignedVerdict memory v = _verdictOf(t, k, P18);
        bytes32 ref = _second(address(t)).mtxConfidentialTransferSecondAuditor(k.t, k.a, P18, _pqAuth(), "", v);
        _record(t, k, ref, b);
    }

    function test_openingForm() public {
        uint256 id = vm.snapshotState();
        for (uint8 i; i < 4; ++i) {
            _landsBy(op, _payC(address(op), alice, 1, i & 1 != 0, i >> 1, i));
            vm.revertToState(id);
        }
        assertEq(_second(address(op)).secondAuditorPsid(), PqzSet.PQZL_AUD2_SPLIT_ID);
    }

    function test_withoutTheOpening() public {
        _landsBy(plain, _payC(address(plain), alice, 2, true, FULL, 1));
        assertEq(_second(address(plain)).secondAuditorPsid(), PqzSet.PQZL_AUD2_ID);
    }

    /// Several payees on an opening token are no form, whatever else is wrong with the call.
    function test_severalOnAnOpeningToken_refused() public {
        Pay memory k = _payC(address(op), alice, 2, true, FULL, 1);
        _refuseC(address(op), k, abi.encodeWithSelector(IPqzToken.OpUnsupported.selector));
        (k.a.uFrom, k.a.recordMode, k.t.legs[0].v) = (hex"00", 7, "");
        _refuseC(address(op), k, abi.encodeWithSelector(IPqzToken.OpUnsupported.selector));
        k.t.legs = new IPqzToken.PqzLeg[](0);
        _refuseC(address(op), k, abi.encodeWithSelector(IPqzToken.OpUnsupported.selector));
    }

    /// Every field of the opening form is asked for, and the three openings are in what the payer signs.
    function test_theOpeningsAreAskedForAndSigned() public {
        IPqzToken.PqzOpening memory gone;
        for (uint256 i; i < 5; ++i) {
            Pay memory k = _payC(address(op), alice, 1, i != 4, FULL, 1);
            if (i == 0) k.a.uFrom = "";
            else if (i == 1) k.a.openingTo = gone;
            else if (i == 2) k.a.openingAuditor = gone;
            else if (i == 3) k.a.openingSecondAuditor = gone;
            else k.a.openingAuditor = _anOpening(1, "auditor"); // without the copy
            _refuseC(
                address(op), k, abi.encodeWithSelector(IPqzToken.BadPayload.selector, i == 4 ? PqzCore.MLKEM_CT : 0)
            );
        }
        for (uint256 i; i < 3; ++i) {
            Pay memory k = _payC(address(op), alice, 1, true, FULL, 1);
            bytes memory st = _second(address(op)).transferSecondAuditorStatement(k.t, k.a, "", 0);
            if (i == 0) k.a.openingTo.sealedSeed[3] ^= 0x01;
            else if (i == 1) k.a.openingAuditor.sealedSeed[3] ^= 0x01;
            else k.a.openingSecondAuditor.sealedSeed[3] ^= 0x01;
            bytes memory s2 = _second(address(op)).transferSecondAuditorStatement(k.t, k.a, "", 0);
            assertTrue(bytes32(_slice(st, 608, 32)) != bytes32(_slice(s2, 608, 32)), "memoHash");
        }
    }

    /// C's record of another scope, the registry's or another token's, is no key of this token.
    function test_cKeyOfTheScope() public {
        for (uint256 i; i < 2; ++i) {
            Pay memory k = _payC(address(op), alice, 1, true, FULL, 1);
            k.a.secondAuditorUA = payee[2];
            if (i == 1) _scoped(payee[2], address(plain), _spk(++keySeed), false);
            _refuseC(
                address(op), k, abi.encodeWithSelector(IPqzSecondAuditor.SecondAuditorKeyMissing.selector, payee[2])
            );
        }
    }

    /// The verdict is over this statement under this form's id: one under the token's own id, one over the built statement and one
    /// of another proof are refused.
    function test_verdictOfAnotherForm_refused() public {
        Pay memory k = _payC(address(op), alice, 1, true, FULL, 1);
        bytes memory st = _second(address(op)).transferSecondAuditorStatement(k.t, k.a, "", 0);
        IPqzToken.PqzVerdict memory v = _verdict(op, st, P18);
        _refuseV(k, _sign(op, VKEY, v), P18, 2);
        v.proofSystemId = PqzSet.PQZL_AUD2_ID;
        _refuseV(k, _sign(op, VKEY, v), P18, 2);
        v.proofSystemId = PqzSet.PQZL_AUD2_SPLIT_ID;
        v.statementHash = keccak256("another");
        _refuseV(k, _sign(op, VKEY, v), P18, 3);
        v.statementHash = keccak256(st);
        _refuseV(k, _sign(op, VKEY, v), hex"01", 4);
        IPqzToken.PqzSignedVerdict memory good = _sign(op, VKEY, v);
        vm.expectRevert(IPqzToken.PqzProofMissing.selector);
        _second(address(op)).mtxConfidentialTransferSecondAuditor(k.t, k.a, "", _pqAuth(), "", good);
        _second(address(op)).mtxConfidentialTransferSecondAuditor(k.t, k.a, P18, _pqAuth(), "", good);
    }

    function _refuseV(Pay memory k, IPqzToken.PqzSignedVerdict memory v, bytes memory proof, uint8 field) internal {
        vm.expectRevert(abi.encodeWithSelector(IPqzToken.PqzVerdictMismatch.selector, field));
        _second(address(op)).mtxConfidentialTransferSecondAuditor(k.t, k.a, proof, _pqAuth(), "", v);
    }

    /// SAU-0076: a `HASH` token takes the payment without its proof and keeps the proof's hash.
    function test_hashTokenNeedsNoProof() public {
        pCarry = 1;
        NormalPqzToken t = _off(false, "second-hash");
        Pay memory k = _payC(address(t), alice, 1, true, FULL, 1);
        IPqzToken.PqzSignedVerdict memory v = _verdictOf(t, k, P18);
        _second(address(t)).mtxConfidentialTransferSecondAuditor(k.t, k.a, "", _pqAuth(), "", v);
        assertEq(t.pqzDebitRecord(alice, 0).proofHash, keccak256(P18));
    }
}

/// @notice The state's auditor by the list beside C (rows 5, 8, 21): who C may be, and the named auditor's rules at this entry.
contract PqzSecondAuditorListTest is PqzSecondAuditorBase {
    uint8 internal constant BIT = 32;
    // `scaas.pqz` and two of its fields (`test/v2/layout/namespaces.json`)
    uint256 internal constant NS = 0xda865ec17214f25b93cdb133d719c79392c290a4b9089fd0bba156256c521500;
    uint256 internal constant LISTED = 29;
    bytes32 internal a1;
    bytes32 internal a2;

    function setUp() public {
        vm.pauseGasMetering();
        _offStack();
        _kit();
        (a1, a2) = (_pqzUA(_pk(41), 11), _pqzUA(_pk(42), 12));
        vm.warp(block.timestamp + notice);
        tok = _newToken("second-list");
        IGovernance(address(tok)).grantRole(BIT, nid(address(this)), _uid());
        _shieldOn(tok, alice, 1000);
        tok.enrolAuditorUA(a1, _pqAuth(), _uid());
        vm.warp(block.timestamp + notice); // enrolled is enabled, in force after the notice
    }

    function _enableAgain() internal {
        tok.enableAuditor(a1, _uid());
        vm.warp(block.timestamp + notice);
    }

    function _uid() internal view returns (bytes32) {
        return EnvKit.codeUidOf(address(tok));
    }

    function _cfg(uint256 maxShielded) internal view override returns (IFactoryToken.TokenConfig memory c) {
        c = super._cfg(maxShielded);
        c.features |= uint256(1) << BIT;
        (c.admin, c.lockedFeatures) = (nid(address(this)), 0);
    }

    function _to(bytes32 a_, bytes32 c, uint256 seed) internal view returns (Pay memory k) {
        k = _payC(address(tok), alice, 2, a_ != 0, FULL, seed);
        (k.a.auditorUA, k.a.secondAuditorUA) = (a_, c);
    }

    /// C may be the shared auditor, a listed or a disabled one: alone, writing no word of the state's auditor, or beside another.
    /// The list is not read for C. The same UA is one payment's auditor and another's C.
    function test_aListedAuditorAsC() public {
        for (uint256 i; i < 3; ++i) {
            if (i == 2) tok.disableAuditor(a1, _uid());
            bytes32 c = i == 0 ? aud : a1;
            Pay memory k = _to(0, c, i);
            vm.record();
            bytes32 ref = _sendC(address(tok), k);
            (bytes32[] memory reads,) = vm.accesses(address(tok));
            for (uint256 j; j < reads.length; ++j) {
                assertTrue(reads[j] != keccak256(abi.encode(c, NS + LISTED)), "C is looked up in the list");
            }
            assertEq(tok.auditorUAOf(ref), tok.auditorUAOf(0), "answers as for an entry without the copy");
            assertEq(tok.entryAuditorUA(ref), 0);
            (bool shared, uint8 check, uint32 epoch) = tok.entryAuditorMeta(ref);
            assertTrue(!shared && check == 0 && epoch == 0, "no word of the state's auditor");
        }
        _enableAgain();
        vm.record();
        bytes32 r1 = _sendC(address(tok), _to(a1, aud, 10));
        (bytes32[] memory rd,) = vm.accesses(address(tok));
        bool seen;
        for (uint256 j; j < rd.length; ++j) {
            seen = seen || rd[j] == keccak256(abi.encode(a1, NS + LISTED));
        }
        assertTrue(seen, "the control: the named auditor is looked up");
        assertEq(tok.auditorUAOf(r1), a1);
        bytes32 r2 = _sendC(address(tok), _to(aud, a1, 11));
        assertEq(tok.auditorUAOf(r2), aud);
        assertEq(_second(address(tok)).secondAuditorOf(r2).secondAuditorUA, a1);
    }

    /// The named auditor's rules hold as at the twin: on the list now, its version, its assignment by the flag.
    function test_theNamedAuditorsRules() public {
        _refuseC(
            address(tok), _to(a2, cAud, 1), abi.encodeWithSelector(IConfidentialToken.AuditorNotListed.selector, a2)
        );
        Pay memory k = _to(a1, cAud, 1);
        k.a.auditorKeyVersion = 1;
        _refuseC(address(tok), k, abi.encodeWithSelector(IPqzToken.AuditorKeyMoved.selector, a1, 1, 0));
        k.a.auditorKeyVersion = 0;
        for (uint8 f = 1; f < 3; ++f) {
            k.a.auditorCheck = f;
            // the shared auditor stands where no one is assigned
            _refuseC(address(tok), k, abi.encodeWithSelector(IConfidentialToken.AuditorNotAssigned.selector, a1, aud));
        }
        k.a.auditorCheck = 1;
        tok.setUaAuditor(alice, a1, _uid());
        bytes32 ref = _sendC(address(tok), k);
        (, uint8 check,) = tok.entryAuditorMeta(ref);
        assertEq(check, 1, "the flag is recorded");
        k = _to(a1, cAud, 2);
        tok.disableAuditor(a1, _uid());
        _refuseC(address(tok), k, abi.encodeWithSelector(IConfidentialToken.AuditorNotListed.selector, a1));
        _enableAgain();
        _sendC(address(tok), k);
    }
}
