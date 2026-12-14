// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {Vm} from "forge-std/Vm.sol";
import {IOpenFactory} from "../../../src/factory/IOpenFactory.sol";
import {IFactoryToken} from "../../../src/factory/IFactoryToken.sol";
import {GovernanceBits} from "../../../src/governance/GovernanceBits.sol";
import {IUARegistry} from "../../../src/ua/IUARegistry.sol";
import {MetaTxLib} from "../../../src/common/MetaTxLib.sol";
import {IMetaTx} from "../../../src/metatx/IMetaTx.sol";
import {IConfidentialToken} from "../../../src/confidential/IConfidentialToken.sol";
import {IRegulatedToken} from "../../../src/regulated/IRegulatedToken.sol";
import {PqzCore} from "../../../src/pqz/PqzCore.sol";
import {PqzCt} from "../../../src/pqz/PqzCt.sol";
import {PqzSet} from "../../../src/pqz/PqzSet.sol";
import {IPqzToken} from "../../../src/pqz/IPqzToken.sol";
import {NormalPqzToken} from "../../../src/pqz/NormalPqzToken.sol";
import {WrappedPqzToken} from "../../../src/pqz/WrappedPqzToken.sol";
import {IPqzPool} from "../../../src/pqz/pool/IPqzPool.sol";
import {POOL_SINK, PqzPoolDigest, PqzPoolDelivery} from "../../../src/pqz/pool/PqzPoolTypes.sol";
import {EnvKit} from "../../helpers/EnvKit.sol";
import {Catalogue, pqzEnv} from "../../helpers/Catalogue.sol";
import {noVerdict} from "../helpers/PqzVerdicts.sol";
import {PQZ_UID, PQZH_ID} from "../helpers/PqzRegistryBase.sol";
import {transferJson, T_TRANSFER} from "../../merge/PqzPairs.t.sol";
import {h, n, ecdsa} from "../../metatx/NamedEntry.t.sol";
import {typedDigest, hexJson} from "../../zether/ZetherTyped.t.sol";
import {HookLeg} from "../../zether/ZetherWrapped.t.sol";
import {PqzPoolStep1Base} from "./PqzPoolStep1Base.sol";

/// Step 1's signed twin, declared on the face only.
interface IPqzPoolSigned {
    function mtxPoolDepositHidden(
        MetaTxLib.UAEnvelope calldata e,
        IPqzToken.PqzTransferArgs calldata t,
        PqzPoolDigest calldata commitment,
        PqzPoolDelivery calldata delivery,
        bytes calldata proof,
        IUARegistry.UASig calldata pqzAuth,
        bytes calldata accHint,
        IUARegistry.UASig calldata auth,
        IPqzToken.PqzSignedVerdict calldata pqzVerdict
    ) external returns (bytes32);
}

/// @notice pqz-pool L2 Task 10 (PQP-0020, PQP-0005, PQP-0009, PQP-0081, PQP-0109): the hidden deposit's step 1, op 1 to
///         `POOL_SINK` on the token's own op-1 path with the folded `memoHash`; its statement view row by row; its records
///         and the sink credit in state; its order of refusals; its twin. The op-1 proof is mocked on its exact input only
///         (`PqzPoolStep1Base`). UNAUDITED.
contract PqzPoolDepositHiddenTest is PqzPoolStep1Base {
    bytes32 internal constant POOL_DEPOSIT_TAG = keccak256("SCAAS-PQZ-POOL-DEPOSIT-V1");
    string internal constant T_DIGEST =
        '"PqzPoolDigest":[{"name":"w0","type":"uint256"},{"name":"w1","type":"uint256"}]';
    string internal constant T_DELIVERY = '"PqzPoolDelivery":[{"name":"kemScheme","type":"uint8"},{"name":"kemCt","type":"bytes"},'
        '{"name":"sealedNote","type":"bytes"},{"name":"creatorMemo","type":"bytes"}]';

    // ------------------------------------------------------------------ the view, row by row (PQP-0061)

    function _dir() internal view returns (string memory) {
        return string.concat(vm.projectRoot(), "/../vectors/pqz-pool/", PqzSet.NAME, "/");
    }

    /// The step-1 row (k = 0) of fixture token `variant` in `entries.json`: its arguments and its statement bytes.
    function _row(string memory variant)
        internal
        view
        returns (
            IPqzToken.PqzTransferArgs memory a,
            PqzPoolDigest memory c,
            PqzPoolDelivery memory d,
            bytes memory st,
            bytes32 m1
        )
    {
        string memory j = vm.readFile(string.concat(_dir(), "entries.json"));
        uint256 i;
        while (
            keccak256(bytes(vm.parseJsonString(j, string.concat(".tokens[", vm.toString(i), "].variant"))))
                != keccak256(bytes(variant))
        ) {
            ++i;
        }
        string memory r = string.concat(".tokens[", vm.toString(i), "].rows[0]");
        assertEq(vm.parseJsonString(j, string.concat(r, ".entry")), "mtxPoolDepositHidden");
        string memory x = string.concat(r, ".args.t.");
        a.p = uint64(vm.parseJsonUint(j, string.concat(x, "p")));
        a.validUntilBlock = vm.parseJsonUint(j, string.concat(x, "validUntilBlock"));
        a.shieldIn = vm.parseJsonUint(j, string.concat(x, "shieldIn"));
        a.fromUA = vm.parseJsonBytes32(j, string.concat(x, "fromUA"));
        a.keyVersion = uint64(vm.parseJsonUint(j, string.concat(x, "keyVersion")));
        a.toUA = vm.parseJsonBytes32(j, string.concat(x, "toUA"));
        a.beneficiaryUA = vm.parseJsonBytes32(j, string.concat(x, "beneficiaryUA"));
        a.salt = bytes16(vm.parseJsonBytes(j, string.concat(x, "salt")));
        a.ownTag = vm.parseJsonBytes32(j, string.concat(x, "ownTag"));
        a.u = vm.parseJsonBytes(j, string.concat(x, "u"));
        a.vTo = vm.parseJsonBytes(j, string.concat(x, "vTo"));
        a.vFrom = vm.parseJsonBytes(j, string.concat(x, "vFrom"));
        a.vAuditor = vm.parseJsonBytes(j, string.concat(x, "vAuditor"));
        a.uFrom = vm.parseJsonBytes(j, string.concat(x, "uFrom"));
        a.sealedMemo = vm.parseJsonBytes(j, string.concat(x, "sealedMemo"));
        c.w0 = vm.parseJsonUint(j, string.concat(r, ".args.commitment.w0"));
        c.w1 = vm.parseJsonUint(j, string.concat(r, ".args.commitment.w1"));
        d.kemScheme = uint8(vm.parseJsonUint(j, string.concat(r, ".args.delivery.kemScheme")));
        d.kemCt = vm.parseJsonBytes(j, string.concat(r, ".args.delivery.kemCt"));
        d.sealedNote = vm.parseJsonBytes(j, string.concat(r, ".args.delivery.sealedNote"));
        d.creatorMemo = vm.parseJsonBytes(j, string.concat(r, ".args.delivery.creatorMemo"));
        m1 = vm.parseJsonBytes32(j, string.concat(r, ".m1"));
        string memory f = vm.readFile(string.concat(_dir(), vm.parseJsonString(j, string.concat(r, ".rowFile"))));
        st = vm.parseJsonBytes(f, ".stmt");
        assertEq(keccak256(st), vm.parseJsonBytes32(j, string.concat(r, ".stmtKeccak")), "the row file's statement");
        assertEq(st.length, vm.parseJsonUint(j, string.concat(r, ".stmtLen")));
    }

    /// `test_<view>_rows`: the view of each fixture token equals its `entries.json` step-1 row byte for byte (`R_TX0`
    /// auditor off, `R_TX` with `v_a`, and an `OFFCHAIN` token, whose direct-call binding the view folds itself), its word
    /// 6 `POOL_SINK`, its `pk_t` the sink key, its word 19 the fold of the row's `m₁`.
    function test_poolDepositHiddenStatement_rows() public {
        if (!_set()) return; // the rows' fixture tokens are those of n2304-kmax4096 (the other sets' rows: CI)
        V[3] memory vs = [_u0(), _u1(), _off()];
        for (uint256 k; k < 3; ++k) {
            address t = _make(vs[k]);
            (
                IPqzToken.PqzTransferArgs memory a,
                PqzPoolDigest memory c,
                PqzPoolDelivery memory d,
                bytes memory want,
                bytes32 m1
            ) = _row(_name(vs[k]));
            bytes memory st = _stmt(t, a, c, d);
            // the OFFCHAIN row's pk_f is the depositor's registry key (entries-fixture.json `uas[].pqzKey`), where an
            // own-key OFFCHAIN token debits her key of its scope (CTR-PQZ-0037): Task 9's stage defect, reported (T10-7);
            // every other byte of the row is compared
            if (vs[k].off) want = _withKey(want, PqzCore.HEADER, _scopedKey(t, alice));
            assertEq(st, want, _name(vs[k]));
            assertEq(_stWord(st, 6), POOL_SINK, "to");
            assertEq(_stWord(st, 19), _fold(m1, c, d), "memoHash");
            assertEq(_slice(st, PqzCore.HEADER + PqzCt.PK, PqzCt.PK), _sinkKey(t), "pk_t = pk_pool");
            assertEq(st.length, k == 1 ? 93312 : 74752, "R_TX with v_a, R_TX0 without (n2304-kmax4096)");
        }
    }

    function _scopedKey(address t, bytes32 ua) internal view returns (bytes memory) {
        (address p,,) = IUARegistry(address(reg)).pqzScopedKeyAt(ua, t, 0);
        return _slice(p.code, 1, PqzCt.PK);
    }

    function _withKey(bytes memory st, uint256 off, bytes memory key) internal pure returns (bytes memory r) {
        r = bytes.concat(st);
        for (uint256 i; i < key.length; ++i) {
            r[off + i] = key[i];
        }
    }

    function _fold(bytes32 m1, PqzPoolDigest memory c, PqzPoolDelivery memory d) internal pure returns (bytes32) {
        return keccak256(abi.encode(m1, POOL_DEPOSIT_TAG, c, keccak256(abi.encode(d))));
    }

    /// op 1's statement to a registered UA with step 1's three changes: word 6 `POOL_SINK`, `pk_t` the sink key, word 19
    /// `fold`.
    function _subst(bytes memory op1, bytes memory sinkKey, bytes32 fold) internal pure returns (bytes memory s) {
        s = bytes.concat(op1);
        bytes32 sink = POOL_SINK;
        assembly ("memory-safe") {
            mstore(add(s, add(32, 192)), sink)
            mstore(add(s, add(32, 608)), fold)
        }
        for (uint256 i; i < sinkKey.length; ++i) {
            s[PqzCore.HEADER + PqzCt.PK + i] = sinkKey[i];
        }
    }

    /// Per class (PQP-0020: the token's own op-1 relation, dispatched before the fold): on `R_TX0`, `R_TX`, `R_TXS` (an
    /// opening token, its sink opening `0^OPEN`) and, at a set with PQZH value tokens, PQZH op 1, step 1's statement is
    /// the token's op-1 statement to `bob` with exactly the three changes (`_subst`), the class's layout and length kept.
    function test_statement_rows_perClass() public {
        address[3] memory ts = [_make(_u0()), _make(_u1()), _opening()];
        for (uint256 k; k < 3; ++k) {
            address t = ts[k];
            bool open = k == 2;
            IPqzToken.PqzTransferArgs memory a = _sinkArgs(t, 40 + k, k != 0);
            if (open) {
                a.uFrom = _blob(70, PqzCt.PK);
                a.openingAuditor = _openingOf(71);
            }
            (PqzPoolDigest memory c, PqzPoolDelivery memory d) = (_c(k + 1), _dFull(k));
            IPqzToken.PqzTransferArgs memory b = _copy(a);
            b.toUA = bob;
            if (open) b.openingTo = _openingOf(72);
            bytes memory op1 = NormalPqzToken(t).transferSingleStatement(b, 0);
            bytes32 m1 = open
                ? keccak256(
                    abi.encodePacked(
                        a.ownTag, keccak256(bytes.concat(new bytes(PqzCore.OPEN), _oBytes(a.openingAuditor)))
                    )
                )
                : keccak256(abi.encodePacked(a.ownTag));
            bytes memory st = _stmt(t, a, c, d);
            assertEq(st, _subst(op1, _sinkKey(t), _fold(m1, c, d)), vm.toString(k));
            assertEq(st.length, op1.length);
        }
        _pqzhClass();
    }

    /// PQZH op 1 (`PqzSet.PQZH_VALUE` sets only; none at n2304-kmax4096): a PQZH release on its own factory, as
    /// `PqzMulti.test_multi_pqzh` makes it.
    function _pqzhClass() internal {
        if (!PqzSet.PQZH_VALUE) return;
        pqv = _newPqzVerifier(PQZH_ID);
        factory = EnvKit.factory(registrar, PQZ_UID, 0);
        Catalogue.release(
            factory,
            IOpenFactory.TokenKind.NORMAL_PQZ,
            1,
            pqzEnv(address(factory), PQZ_UID, address(reg), address(pqv), poolSink),
            type(NormalPqzToken).creationCode
        );
        vm.prank(registrar);
        factory.setTokenKindEnabled(IOpenFactory.TokenKind.NORMAL_PQZ, true, EnvKit.uidOf(address(factory)));
        address t = _make(_u1());
        assertEq(NormalPqzToken(t).proofSystemId(), PQZH_ID);
        IPqzToken.PqzTransferArgs memory a = _sinkArgs(t, 50, true);
        IPqzToken.PqzTransferArgs memory b = _copy(a);
        b.toUA = bob;
        (PqzPoolDigest memory c, PqzPoolDelivery memory d) = (_c(9), _dEmpty());
        bytes memory st = _stmt(t, a, c, d);
        bytes memory op1 = NormalPqzToken(t).transferSingleStatement(b, 0);
        assertEq(st, _subst(op1, _sinkKey(t), _fold(keccak256(abi.encodePacked(a.ownTag)), c, d)), "PQZH op 1");
    }

    function _copy(IPqzToken.PqzTransferArgs memory a) internal pure returns (IPqzToken.PqzTransferArgs memory) {
        return abi.decode(abi.encode(a), (IPqzToken.PqzTransferArgs));
    }

    function _openingOf(uint256 seed) internal pure returns (IPqzToken.PqzOpening memory o) {
        (o.mlkemCt, o.x25519Eph, o.sealedSeed) =
        (_blob(seed, PqzCore.MLKEM_CT), keccak256(abi.encode("eph", seed)), _blob(seed + 1, PqzCore.SEALED_SEED));
    }

    function _oBytes(IPqzToken.PqzOpening memory o) internal pure returns (bytes memory) {
        return abi.encodePacked(o.mlkemCt, o.x25519Eph, o.sealedSeed);
    }

    /// The fold (PQP-0020): `_fold` reproduces `typed.json`'s `fold` rows (an empty and a populated delivery), and the
    /// view's word 19 is the fold of op 1's word with this commitment and this delivery, for an empty and a populated
    /// one; a change of the delivery alone changes it (mutants `step1-memohash-unfolded`, `step1-fold-skips-delivery`).
    function test_foldedMemoHash_rows() public {
        string memory j = vm.readFile(string.concat(_dir(), "typed.json"));
        for (uint256 i; i < 2; ++i) {
            string memory r = string.concat(".fold[", vm.toString(i), "]");
            PqzPoolDigest memory c = PqzPoolDigest(
                vm.parseJsonUint(j, string.concat(r, ".commitment.w0")),
                vm.parseJsonUint(j, string.concat(r, ".commitment.w1"))
            );
            PqzPoolDelivery memory d = PqzPoolDelivery(
                uint8(vm.parseJsonUint(j, string.concat(r, ".delivery.kemScheme"))),
                vm.parseJsonBytes(j, string.concat(r, ".delivery.kemCt")),
                vm.parseJsonBytes(j, string.concat(r, ".delivery.sealedNote")),
                vm.parseJsonBytes(j, string.concat(r, ".delivery.creatorMemo"))
            );
            assertEq(
                _fold(vm.parseJsonBytes32(j, string.concat(r, ".m1")), c, d),
                vm.parseJsonBytes32(j, string.concat(r, ".memoHash")),
                r
            );
        }
        address t = _make(_u0());
        IPqzToken.PqzTransferArgs memory a = _sinkArgs(t, 3, false);
        bytes32 m1 = keccak256(abi.encodePacked(a.ownTag));
        assertEq(m1, 0x290decd9548b62a8d60345a988386fc84ba6bc95484008f6362f93160ef3e563, "BUNDLE, ownTag 0");
        PqzPoolDigest memory c1 = _c(5);
        bytes32 e = _stWord(_stmt(t, a, c1, _dEmpty()), 19);
        bytes32 f = _stWord(_stmt(t, a, c1, _dFull(1)), 19);
        assertEq(e, _fold(m1, c1, _dEmpty()), "empty delivery");
        assertEq(f, _fold(m1, c1, _dFull(1)), "populated delivery");
        assertNotEq(e, f, "the delivery is bound");
        assertNotEq(e, m1, "folded");
    }

    // ------------------------------------------------------------------ the receiver, the effects

    function test_toNotSink_reverts() public {
        address t = _make(_u0());
        IPqzToken.PqzTransferArgs memory a = _args(t, bob, 0, 0, 1, false);
        vm.expectRevert(IPqzPool.PoolSinkRequired.selector);
        IPqzPool(t).mtxPoolDepositHidden(a, _c(1), _dEmpty(), P, _pqAuth(), "", noVerdict());
        vm.expectRevert(IPqzPool.PoolSinkRequired.selector);
        IPqzPool(t).poolDepositHiddenStatement(a, _c(1), _dEmpty(), 0);
        _land(t, _sinkArgs(t, 1, false), _c(1), _dEmpty()); // control
    }

    /// The effects (PQP-0020 step 3, PQP-0009): `depositCount` 0 → 1, one reserved leaf, the record (`source` 1,
    /// `status` 1, `entryRef`, salt, the send counter, the key version, the commitment, the depositor), `depositsOf`, the
    /// sink credit at op 1's offsets of `u` and `v_t` in the op blob, `PoolDepositPending` and op 1's `ConfidentialTransfer`
    /// to the sink; no pending slot for anyone and no `Credited` (mutant `step1-writes-pending-slot`).
    function test_lands_recordsAndEvent() public {
        address t = _make(_u1());
        IPqzToken.PqzTransferArgs memory a = _sinkArgs(t, 7, true);
        PqzPoolDigest memory c = _c(11);
        bytes32 ref = keccak256(abi.encode(PqzCore.TAG_ENTRY, block.chainid, PQZ_UID, t, alice, uint256(0)));
        _accept(_stmt(t, a, c, _dEmpty()), P);
        vm.recordLogs();
        vm.expectEmit(true, true, false, true, t);
        emit IPqzPool.PoolDepositPending(0, alice, ref);
        bytes32 got = IPqzPool(t).mtxPoolDepositHidden(a, c, _dEmpty(), P, _pqAuth(), "", noVerdict());
        assertEq(got, ref, "op 1's entryRef");
        Vm.Log[] memory logs = vm.getRecordedLogs();
        bool transfer;
        for (uint256 i; i < logs.length; ++i) {
            assertTrue(logs[i].topics[0] != IPqzToken.Credited.selector, "no Credited");
            if (logs[i].topics[0] == IConfidentialToken.ConfidentialTransfer.selector) {
                transfer = true;
                assertEq(logs[i].topics[3], POOL_SINK, "to the sink");
            }
        }
        assertTrue(transfer, "op 1's event");
        assertEq(_depositCount(t), 1);
        assertEq(_reserved(t), 1);
        assertEq(bytes32(_depositWord(t, 0, 0)), alice, "depositor");
        assertEq(bytes32(_depositWord(t, 0, 1)), ref, "entryRef");
        assertEq(_depositWord(t, 0, 2), c.w0);
        assertEq(_depositWord(t, 0, 3), c.w1);
        uint256 w4 = _depositWord(t, 0, 4);
        assertEq(bytes16(uint128(w4)), a.salt, "salt");
        assertEq(uint64(w4 >> 128), 0, "sendCounter");
        assertEq(uint64(w4 >> 192), 0, "keyVersion");
        uint256 w5 = _depositWord(t, 0, 5);
        assertEq(uint8(w5 >> 96), 1, "source 1");
        assertEq(uint8(w5 >> 104), 1, "status 1");
        assertEq(uint32(w5 >> 64), 0, "leafIndex unset");
        uint256 ofSlot = _at(uint256(alice), S_DEPOSITS_OF);
        assertEq(uint256(vm.load(t, bytes32(ofSlot))), 1, "depositsOf length");
        assertEq(uint32(uint256(vm.load(t, keccak256(abi.encode(ofSlot))))), 0, "depositsOf[0]");
        (address blob, uint16 uOff, uint16 vOff, bool used) = _sinkCredit(t, 0);
        assertEq(blob.code.length > 0, true, "the op blob");
        assertEq(uOff, 16);
        assertEq(vOff, 16 + PqzCt.PKP);
        assertFalse(used);
        assertEq(IPqzToken(t).pqzAccount(POOL_SINK, 0).pendingCount, 0, "no pending slot");
        assertEq(IPqzToken(t).pqzAccount(alice, 0).sendCounter, 1);
    }

    /// Never lose ciphertext: the sink credit's `u` and `v_t` are the op blob's, in contract state, as op 1 stores them.
    function test_ciphertextInState() public {
        address t = _make(_u1());
        IPqzToken.PqzTransferArgs memory a = _sinkArgs(t, 8, true);
        bytes32 ref = _land(t, a, _c(2), _dEmpty());
        bytes memory blob = NormalPqzToken(t).pqzEntryBlob(ref);
        (address ptr, uint16 uOff, uint16 vOff,) = _sinkCredit(t, 0);
        assertEq(_slice(ptr.code, 1, ptr.code.length - 1), blob, "the record's blob is the entry's");
        assertEq(_slice(blob, uOff, PqzCt.PKP), PqzCt.packMem(a.u), "u");
        assertEq(_slice(blob, vOff, PqzCt.VP), PqzCt.packMem(a.vTo), "v_t");
        assertEq(_slice(blob, 0, 16), abi.encodePacked(a.salt), "salt");
    }

    /// `totalShielded` and the pool's public units move as op 1's (`+ shieldIn − fee`; D19): `shieldIn` pulled from
    /// this test's public balance, `txFee` to the beneficiary.
    function test_totalShielded_asOp1() public {
        address t = _make(_u0());
        _public(NormalPqzToken(t), address(this), 50 * SCALE);
        uint256 total = NormalPqzToken(t).totalShielded();
        uint256 pool = NormalPqzToken(t).balanceOf(MetaTxLib.SHIELD_POOL);
        _land(t, _args(t, POOL_SINK, bob, 20, 4, false), _c(3), _dEmpty());
        assertEq(NormalPqzToken(t).totalShielded(), total + 20 - FEE, "+ shieldIn - fee");
        assertEq(NormalPqzToken(t).balanceOf(MetaTxLib.SHIELD_POOL), pool + (20 - FEE) * SCALE);
        assertEq(NormalPqzToken(t).balanceOf(address(this)), 30 * SCALE, "shieldIn pulled");
    }

    /// `OFFCHAIN` (CTR-PQZ-0036): the verifier fee as op 1's, in the fee word, paid to the verifier from the pool.
    function test_verifierFee_asOp1() public {
        (vFee, vFeeMax) = (5, 9);
        address t = _make(_off());
        (vFee, vFeeMax) = (0, 0);
        assertEq(IPqzToken(t).pqzVerifyConfig().verifierFee, 5);
        uint256 total = NormalPqzToken(t).totalShielded();
        IPqzToken.PqzTransferArgs memory a = _sinkArgs(t, 6, false);
        bytes memory st = _stmt(t, a, _c(4), _dEmpty());
        assertEq(uint256(_stWord(st, 8)), 5, "the fee word");
        _dep(t, a, _c(4), _dEmpty());
        assertEq(NormalPqzToken(t).totalShielded(), total - 5);
        assertEq(NormalPqzToken(t).balanceOf(address(0x0FF5EE)), 5 * SCALE, "to the verifier");
        assertEq(_depositCount(t), 1);
    }

    // ------------------------------------------------------------------ opening tokens (controller call 36)

    /// On an opening token the sink's `openingTo` is empty: the blob keeps op 1's fixed layout, `O_t` `OPEN` zero bytes
    /// then `O_a`; the openings' hash is `keccak256(0^OPEN ‖ O_a)`. A populated `openingTo` to the sink is `BadPayload`.
    function test_openingToken_emptyOpeningTo_fixedLayout() public {
        address t = _opening();
        IPqzToken.PqzTransferArgs memory a = _sinkArgs(t, 9, true);
        a.uFrom = _blob(80, PqzCt.PK);
        a.openingAuditor = _openingOf(81);
        PqzPoolDigest memory c = _c(6);
        bytes memory st = _stmt(t, a, c, _dEmpty());
        bytes32 oh = keccak256(bytes.concat(new bytes(PqzCore.OPEN), _oBytes(a.openingAuditor)));
        assertEq(_stWord(st, 19), _fold(keccak256(abi.encodePacked(a.ownTag, oh)), c, _dEmpty()));
        bytes32 ref = _land(t, a, c, _dEmpty());
        bytes memory blob = NormalPqzToken(t).pqzEntryBlob(ref);
        uint256 at = 16 + 2 * PqzCt.PKP + 3 * PqzCt.VP + 32; // R (u, v_t, v_a, toUA), u_f, v_f
        assertEq(_slice(blob, at, PqzCore.OPEN), new bytes(PqzCore.OPEN), "O_t: OPEN zero bytes");
        assertEq(_slice(blob, at + PqzCore.OPEN, PqzCore.OPEN), _oBytes(a.openingAuditor), "O_a");
        IPqzToken.PqzTransferArgs memory b = _sinkArgs(t, 10, true);
        (b.uFrom, b.openingAuditor, b.openingTo) = (_blob(82, PqzCt.PK), _openingOf(83), _openingOf(84));
        vm.expectRevert(abi.encodeWithSelector(IPqzToken.BadPayload.selector, PqzCore.MLKEM_CT));
        IPqzPool(t).mtxPoolDepositHidden(b, c, _dEmpty(), P, _pqAuth(), "", noVerdict());
    }

    /// The exception is the sink's only (mutant `step1-empty-opening-everywhere`): op 1 to `bob` with an empty
    /// `openingTo` is still `BadPayload`; with it populated the same op passes the parse (the control: the proof).
    function test_openingToken_emptyOpeningTo_refusedOutsidePool() public {
        address t = _opening();
        IPqzToken.PqzTransferArgs memory b = _args(t, bob, 0, 0, 11, true);
        (b.uFrom, b.openingAuditor) = (_blob(85, PqzCt.PK), _openingOf(86));
        vm.expectRevert(abi.encodeWithSelector(IPqzToken.BadPayload.selector, uint256(0)));
        NormalPqzToken(t).mtxConfidentialTransferSingle(b, P, _pqAuth(), "", noVerdict());
        b.openingTo = _openingOf(87);
        vm.expectRevert(abi.encodeWithSelector(IPqzToken.PqzVerdictMismatch.selector, uint8(0)));
        NormalPqzToken(t).mtxConfidentialTransferSingle(b, P, _pqAuth(), "", noVerdict());
    }

    /// The auditor leg as op 1's: `OPTIONAL` with or without `v_a` (the statement's length op 1's for each), `NONE`
    /// refuses one (`AuditorForbidden`).
    function test_auditorLeg_asOp1() public {
        address t1 = _make(_u1());
        for (uint256 k; k < 2; ++k) {
            IPqzToken.PqzTransferArgs memory a = _sinkArgs(t1, 12 + k, k == 0);
            IPqzToken.PqzTransferArgs memory b = _copy(a);
            b.toUA = bob;
            assertEq(_stmt(t1, a, _c(7), _dEmpty()).length, NormalPqzToken(t1).transferSingleStatement(b, 0).length);
            _land(t1, a, _c(7), _dEmpty());
        }
        assertEq(_depositCount(t1), 2);
        address t0 = _make(_u0());
        IPqzToken.PqzTransferArgs memory x = _sinkArgs(t0, 14, true);
        vm.expectRevert(IPqzToken.AuditorForbidden.selector);
        IPqzPool(t0).mtxPoolDepositHidden(x, _c(9), _dEmpty(), P, _pqAuth(), "", noVerdict());
    }

    // ------------------------------------------------------------------ the order of refusals (step 1)

    /// `depositCount < 2^32` (PQP-0009): the last number lands, the next is `PoolDepositsFull`, before the signature and
    /// the proof (no proof accepted for it).
    function test_depositsFull() public {
        address t = _make(_u0());
        bytes32 s = bytes32(ROOT + S_DEPOSIT_COUNT);
        vm.store(t, s, bytes32((uint256(vm.load(t, s)) & ~uint256(type(uint64).max)) | (2 ** 32 - 1)));
        _land(t, _sinkArgs(t, 16, false), _c(10), _dEmpty());
        assertEq(_depositCount(t), 2 ** 32);
        IPqzToken.PqzTransferArgs memory a = _sinkArgs(t, 17, false);
        vm.expectRevert(IPqzPool.PoolDepositsFull.selector);
        IPqzPool(t).mtxPoolDepositHidden(a, _c(11), _dEmpty(), P, _pqAuth(), "", noVerdict());
    }

    /// A free leaf slot (PQP-0007): `nextIndex + reservedLeaves = 2^32 − 1` lands and reserves the last slot; the next
    /// step 1 is `TreeFull`, before the debit, the signature and the proof (mutant `step1-no-reserve`).
    function test_treeFull() public {
        address t = _make(_u0());
        vm.store(t, bytes32(ROOT), bytes32(uint256(2 ** 32 - 1)));
        _land(t, _sinkArgs(t, 18, false), _c(12), _dEmpty());
        assertEq(_reserved(t), 1);
        IPqzToken.PqzTransferArgs memory a = _sinkArgs(t, 19, false);
        uint64 sc = IPqzToken(t).pqzAccount(alice, 0).sendCounter;
        vm.expectRevert(IPqzPool.TreeFull.selector);
        IPqzPool(t).mtxPoolDepositHidden(a, _c(13), _dEmpty(), P, _pqAuth(), "", noVerdict());
        assertEq(IPqzToken(t).pqzAccount(alice, 0).sendCounter, sc, "no debit");
        assertEq(bytes4(IPqzPool.TreeFull.selector), bytes4(keccak256("TreeFull()")), "PqzPoolTree.TreeFull's selector");
    }

    /// PQP-0081's lengths (mutant `step1-delivery-unchecked`): all empty and the populated form land; each length one
    /// off, a field set under `kemScheme` 0 and `kemScheme` 2 are `DeliveryMalformed`, after the room checks and before
    /// the proof.
    function test_deliveryMalformed_table() public {
        address t = _make(_u0());
        PqzPoolDelivery[7] memory bad;
        for (uint256 i; i < 7; ++i) {
            bad[i] = _dFull(i);
        }
        bad[0].kemCt = _blob(1, 1599);
        bad[1].sealedNote = _blob(1, 134);
        bad[2].creatorMemo = _blob(1, 80);
        bad[3].kemScheme = 2;
        bad[4] = _dEmpty();
        bad[4].creatorMemo = hex"01";
        bad[5] = _dEmpty();
        bad[5].kemScheme = 1;
        bad[6].kemScheme = 0;
        for (uint256 i; i < 7; ++i) {
            IPqzToken.PqzTransferArgs memory a = _sinkArgs(t, 20 + i, false);
            _accept(_stmt(t, a, _c(14), bad[i]), P);
            vm.expectRevert(IPqzPool.DeliveryMalformed.selector);
            IPqzPool(t).mtxPoolDepositHidden(a, _c(14), bad[i], P, _pqAuth(), "", noVerdict());
        }
        _land(t, _sinkArgs(t, 30, false), _c(14), _dEmpty());
        _land(t, _sinkArgs(t, 31, false), _c(15), _dFull(9));
        assertEq(_depositCount(t), 2);
    }

    // ------------------------------------------------------------------ the proof and the signature

    /// Coordinator (b), (c): the accept mock is the exact input; the same statement with one proof byte flipped misses
    /// it and reads `ProofRejected()` (mutant `step1-op1-mock-wildcard`); the unflipped proof lands.
    function test_op1Mock_otherProofByte_rejected() public {
        address t = _make(_u0());
        IPqzToken.PqzTransferArgs memory a = _sinkArgs(t, 32, false);
        _accept(_stmt(t, a, _c(16), _dEmpty()), P);
        bytes memory other = bytes.concat(P);
        other[3] ^= 0x01;
        vm.expectRevert(IPqzToken.ProofRejected.selector);
        IPqzPool(t).mtxPoolDepositHidden(a, _c(16), _dEmpty(), other, _pqAuth(), "", noVerdict());
        _dep(t, a, _c(16), _dEmpty());
        assertEq(_depositCount(t), 1);
    }

    /// The signed-entry rule: a changed input (the commitment, then the delivery) re-signed by the holder reaches the
    /// proof, which was over the old statement: `ProofRejected()`.
    function test_changedInput_proofRejected() public {
        address t = _make(_u0());
        IPqzToken.PqzTransferArgs memory a = _sinkArgs(t, 33, false);
        _accept(_stmt(t, a, _c(17), _dEmpty()), P);
        PqzPoolDigest memory c2 = _c(18);
        _onlyDigest(alice, _authDigest(t, _stmt(t, a, c2, _dEmpty()), P));
        vm.expectRevert(IPqzToken.ProofRejected.selector);
        IPqzPool(t).mtxPoolDepositHidden(a, c2, _dEmpty(), P, _pqAuth(), "", noVerdict());
        _onlyDigest(alice, _authDigest(t, _stmt(t, a, _c(17), _dFull(2)), P));
        vm.expectRevert(IPqzToken.ProofRejected.selector);
        IPqzPool(t).mtxPoolDepositHidden(a, _c(17), _dFull(2), P, _pqAuth(), "", noVerdict());
        _onlyDigest(alice, _authDigest(t, _stmt(t, a, _c(17), _dEmpty()), P));
        _dep(t, a, _c(17), _dEmpty()); // control
    }

    /// The holder's `pqzAuth` binds the commitment and the delivery through word 19: over the old input, a changed one is
    /// `AuthRejected()` before the proof (the proof accepted for every input here).
    function test_changedInput_oldSignature_authRejected() public {
        address t = _make(_u0());
        IPqzToken.PqzTransferArgs memory a = _sinkArgs(t, 34, false);
        _onlyDigest(alice, _authDigest(t, _stmt(t, a, _c(19), _dEmpty()), P));
        _accept(_stmt(t, a, _c(20), _dEmpty()), P);
        _accept(_stmt(t, a, _c(19), _dFull(3)), P);
        vm.expectRevert(IPqzToken.AuthRejected.selector);
        IPqzPool(t).mtxPoolDepositHidden(a, _c(20), _dEmpty(), P, _pqAuth(), "", noVerdict());
        vm.expectRevert(IPqzToken.AuthRejected.selector);
        IPqzPool(t).mtxPoolDepositHidden(a, _c(19), _dFull(3), P, _pqAuth(), "", noVerdict());
        _land(t, a, _c(19), _dEmpty()); // control
    }

    // ------------------------------------------------------------------ the twin (PQP-0109, controller call 60)

    function _dJson(PqzPoolDelivery memory d) internal pure returns (string memory) {
        return string.concat(
            '{"kemScheme":',
            n(d.kemScheme),
            ',"kemCt":',
            hexJson(d.kemCt),
            ',"sealedNote":',
            hexJson(d.sealedNote),
            ',"creatorMemo":',
            hexJson(d.creatorMemo),
            "}"
        );
    }

    function _cJson(PqzPoolDigest memory c) internal pure returns (string memory) {
        return string.concat('{"w0":', n(c.w0), ',"w1":', n(c.w1), "}");
    }

    /// the struct's extra members, their message and the nested types (the commitment's and the delivery's or not)
    struct Parts {
        string fields;
        string extra;
        string nested;
    }

    function _parts(bool withC, bool withD, PqzPoolDigest memory c, PqzPoolDelivery memory d)
        internal
        pure
        returns (Parts memory r)
    {
        r.fields = string.concat(
            withC ? '{"name":"commitment","type":"PqzPoolDigest"},' : "",
            withD ? '{"name":"delivery","type":"PqzPoolDelivery"},' : ""
        );
        r.extra = string.concat(
            withC ? string.concat('"commitment":', _cJson(c), ",") : "",
            withD ? string.concat('"delivery":', _dJson(d), ",") : ""
        );
        r.nested = string.concat(
            ",", T_TRANSFER, withC ? string.concat(",", T_DIGEST) : "", withD ? string.concat(",", T_DELIVERY) : ""
        );
    }

    /// `auth` over the named struct `primary` with the commitment (`withC`) and the delivery (`withD`) members or not.
    function _twinSig(
        address t,
        string memory primary,
        bool withC,
        bool withD,
        MetaTxLib.UAEnvelope memory u,
        IPqzToken.PqzTransferArgs memory a
    ) internal view returns (IUARegistry.UASig memory s) {
        Parts memory q = _parts(withC, withD, _c(21), _dEmpty());
        string memory m = _msgOf(u, _argMsg(transferJson(a), q.extra, P, ""));
        s.signature = ecdsa(PK, typedDigest(t, primary, _argFields(true, "PqzTransferArgs", q.fields), q.nested, m));
    }

    function _twin(
        address t,
        MetaTxLib.UAEnvelope memory u,
        IPqzToken.PqzTransferArgs memory a,
        IUARegistry.UASig memory s
    ) internal returns (bytes32) {
        vm.prank(relayer);
        return IPqzPoolSigned(t).mtxPoolDepositHidden(u, a, _c(21), _dEmpty(), P, _pqAuth(), "", s, noVerdict());
    }

    /// Relayed: `auth` over `UAPqzPoolDepositHidden` (op 1's struct with the commitment and the delivery) lands, its
    /// statement under the envelope's binding; the nonce is used once.
    function test_twin_authOverUAPqzPoolDepositHidden_lands() public {
        address t = _make(_u0());
        MetaTxLib.UAEnvelope memory u = _uaEnv(0);
        IPqzToken.PqzTransferArgs memory a = _sinkArgs(t, 35, false);
        _accept(IPqzPool(t).poolDepositHiddenStatement(a, _c(21), _dEmpty(), _uaBindingOf(NormalPqzToken(t), u)), P);
        IUARegistry.UASig memory s = _twinSig(t, "UAPqzPoolDepositHidden", true, true, u, a);
        _twin(t, u, a, s);
        assertEq(_depositCount(t), 1);
        assertEq(NormalPqzToken(t).mtxNonce(u.from, LANE), 1);
        vm.prank(relayer);
        vm.expectRevert(abi.encodeWithSelector(IMetaTx.MetaTxBadNonce.selector, 1, 0));
        IPqzPoolSigned(t).mtxPoolDepositHidden(u, a, _c(21), _dEmpty(), P, _pqAuth(), "", s, noVerdict());
    }

    /// A signature over op 1's own struct `UAPqzTransferSingle` (the same arguments) authorizes no step 1
    /// (mutant `twin-accepts-transfer-single-auth`).
    function test_twin_authOverUAPqzTransferSingle_refused() public {
        address t = _make(_u0());
        MetaTxLib.UAEnvelope memory u = _uaEnv(0);
        IPqzToken.PqzTransferArgs memory a = _sinkArgs(t, 36, false);
        _accept(IPqzPool(t).poolDepositHiddenStatement(a, _c(21), _dEmpty(), _uaBindingOf(NormalPqzToken(t), u)), P);
        IUARegistry.UASig memory s = _twinSig(t, "UAPqzTransferSingle", false, false, u, a);
        vm.expectRevert(IMetaTx.MetaTxBadSignature.selector);
        _twin(t, u, a, s);
        _twin(t, u, a, _twinSig(t, "UAPqzPoolDepositHidden", true, true, u, a)); // control
    }

    function test_twin_authOmitsCommitment_refused() public {
        address t = _make(_u0());
        MetaTxLib.UAEnvelope memory u = _uaEnv(0);
        IPqzToken.PqzTransferArgs memory a = _sinkArgs(t, 37, false);
        IUARegistry.UASig memory s = _twinSig(t, "UAPqzPoolDepositHidden", false, true, u, a);
        vm.expectRevert(IMetaTx.MetaTxBadSignature.selector);
        _twin(t, u, a, s);
    }

    function test_twin_authOmitsDelivery_refused() public {
        address t = _make(_u0());
        MetaTxLib.UAEnvelope memory u = _uaEnv(0);
        IPqzToken.PqzTransferArgs memory a = _sinkArgs(t, 38, false);
        IUARegistry.UASig memory s = _twinSig(t, "UAPqzPoolDepositHidden", true, false, u, a);
        vm.expectRevert(IMetaTx.MetaTxBadSignature.selector);
        _twin(t, u, a, s);
    }

    // ------------------------------------------------------------------ PAUSE, re-entry

    /// Kind 12: step 1 under PAUSE is `TokenPaused` (op 1's sender row); after the pause it lands.
    function test_paused_refuses() public {
        address t = _make(_reg());
        uint64 until = uint64(block.timestamp + 1 days);
        vm.prank(issuer);
        IRegulatedToken(t).pause(REF, until, EnvKit.codeUidOf(t));
        IPqzToken.PqzTransferArgs memory a = _sinkArgs(t, 39, true);
        vm.expectRevert(abi.encodeWithSelector(IRegulatedToken.TokenPaused.selector, until));
        IPqzPool(t).mtxPoolDepositHidden(a, _c(22), _dEmpty(), P, _pqAuth(), "", noVerdict());
        vm.warp(until + 1);
        _land(t, a, _c(22), _dEmpty());
        assertEq(_depositCount(t), 1);
    }

    /// Part C: step 1 called from inside another entry of the token (a wrapped token's leg re-entering from
    /// `mtxWrapShield`) is `Reentrancy()`; the harness disarmed, the same call lands.
    function test_reentry_refused() public {
        _releaseWrapped();
        HookLeg hook = new HookLeg();
        IFactoryToken.TokenConfig memory c = _cfg(MAX_SHIELDED);
        c.features = (1 << GovernanceBits.PAYABLE);
        (c.lockedFeatures, c.roles.minter) = (0, 0);
        c.legs = new IFactoryToken.Leg[](1);
        c.legs[0] = IFactoryToken.Leg(address(hook), 1, 1);
        IFactoryToken.PqzPoolConfig memory p;
        (p.mode, p.maxFee) = (1, MAX_FEE);
        p.denominations = new uint64[](1);
        p.denominations[0] = 1_000_000;
        c.conf.pqzPool = p;
        address t = factory.createToken(IOpenFactory.TokenKind.WRAPPED_PQZ, 1, abi.encode(c), "hook-pool");
        _holders(t);
        assertTrue(IPqzPool(t).poolOn());
        hook.mint(address(this), 2 * SCALE);
        hook.approve(t, type(uint256).max);
        WrappedPqzToken(payable(t)).mtxWrapShield(address(hook), SCALE, alice);
        IPqzToken.PqzTransferArgs memory a = _sinkArgs(t, 40, true);
        _accept(_stmt(t, a, _c(23), _dEmpty()), P);
        hook.arm(
            t, abi.encodeCall(IPqzPool.mtxPoolDepositHidden, (a, _c(23), _dEmpty(), P, _pqAuth(), "", noVerdict()))
        );
        vm.expectRevert(IMetaTx.Reentrancy.selector);
        WrappedPqzToken(payable(t)).mtxWrapShield(address(hook), SCALE, bob);
        assertEq(_depositCount(t), 0);
        hook.arm(address(0), "");
        _dep(t, a, _c(23), _dEmpty());
        assertEq(_depositCount(t), 1);
    }
}
