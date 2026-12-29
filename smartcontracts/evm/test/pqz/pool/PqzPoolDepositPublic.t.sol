// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {MessageHashUtils} from "@openzeppelin/contracts/utils/cryptography/MessageHashUtils.sol";
import {IOpenFactory} from "../../../src/factory/IOpenFactory.sol";
import {IFactoryToken} from "../../../src/factory/IFactoryToken.sol";
import {GovernanceBits} from "../../../src/governance/GovernanceBits.sol";
import {IUARegistry} from "../../../src/ua/IUARegistry.sol";
import {MetaTxLib} from "../../../src/common/MetaTxLib.sol";
import {IMetaTx} from "../../../src/metatx/IMetaTx.sol";
import {IUALedger} from "../../../src/metatx/IUALedger.sol";
import {IRegulatedToken} from "../../../src/regulated/IRegulatedToken.sol";
import {PqzCore} from "../../../src/pqz/PqzCore.sol";
import {IPqzToken} from "../../../src/pqz/IPqzToken.sol";
import {NormalPqzToken} from "../../../src/pqz/NormalPqzToken.sol";
import {WrappedPqzToken} from "../../../src/pqz/WrappedPqzToken.sol";
import {IPqzPool} from "../../../src/pqz/pool/IPqzPool.sol";
import {PqzPoolDepositLib} from "../../../src/pqz/pool/PqzPoolDepositLib.sol";
import {PqzPoolHashMds} from "../../../src/pqz/pool/PqzPoolHashMds.sol";
import {PqzPoolHashP2} from "../../../src/pqz/pool/PqzPoolHashP2.sol";
import {PqzPoolDigest, PqzPoolDelivery, PqzPoolPublicDeposit} from "../../../src/pqz/pool/PqzPoolTypes.sol";
import {EnvKit} from "../../helpers/EnvKit.sol";
import {nid} from "../../helpers/Ids.sol";
import {noVerdict} from "../helpers/PqzVerdicts.sol";
import {HookLeg} from "../../zether/ZetherWrapped.t.sol";
import {PqzPoolStep2Base} from "./PqzPoolStep2Base.sol";

/// @notice pqz-pool L2 Task 12's public-deposit helpers (shared with `PqzPoolDeliveryTest`). UNAUDITED.
abstract contract PqzPoolPublicBase is PqzPoolStep2Base {
    bytes32 internal constant PURPOSE_PQZ_POOL = keccak256("scaas.ua.purpose.pqz-pool.v1");
    bytes32 internal constant PUB_TYPEHASH = keccak256(
        "PqzPoolPublicDeposit(bytes32 chainUid,address token,bytes32 depositor,uint64 denomination,uint8 passed,PqzPoolDigest precommitment,bytes16 salt,PqzPoolDelivery delivery,uint256 batch,uint256 nonce,uint64 validUntilBlock)"
        "PqzPoolDelivery(uint8 kemScheme,bytes kemCt,bytes sealedNote,bytes creatorMemo)"
        "PqzPoolDigest(uint256 w0,uint256 w1)"
    );
    bytes32 internal constant DELIVERY_TYPEHASH =
        keccak256("PqzPoolDelivery(uint8 kemScheme,bytes kemCt,bytes sealedNote,bytes creatorMemo)");
    bytes32 internal constant DIGEST_TYPEHASH = keccak256("PqzPoolDigest(uint256 w0,uint256 w1)");
    uint256 internal constant PQZ_ROOT = 0xda865ec17214f25b93cdb133d719c79392c290a4b9089fd0bba156256c521500;
    uint64 internal constant D1 = 1_000_000; // the fixture tokens' first denomination

    // ------------------------------------------------------------------ helpers

    /// A public deposit of `alice` on `t` at her lane 0's next nonce, the empty delivery.
    function _pub(address t, uint64 d, uint8 passed, uint256 seed)
        internal
        view
        returns (PqzPoolPublicDeposit memory p)
    {
        p = PqzPoolPublicDeposit(
            EnvKit.codeUidOf(t),
            t,
            alice,
            d,
            passed,
            _c(seed),
            bytes16(uint128(seed)),
            _dEmpty(),
            0,
            NormalPqzToken(t).mtxNonce(alice, 0),
            uint64(_vub())
        );
    }

    /// The EIP-712 `hashStruct` of `p`, written out here (PQP-0109), not the token's.
    function _hashPub(PqzPoolPublicDeposit memory p) internal pure returns (bytes32) {
        bytes32 dl = keccak256(
            abi.encode(
                DELIVERY_TYPEHASH,
                p.delivery.kemScheme,
                keccak256(p.delivery.kemCt),
                keccak256(p.delivery.sealedNote),
                keccak256(p.delivery.creatorMemo)
            )
        );
        bytes32 pc = keccak256(abi.encode(DIGEST_TYPEHASH, p.precommitment.w0, p.precommitment.w1));
        return keccak256(
            bytes.concat(
                abi.encode(PUB_TYPEHASH, p.chainUid, p.token, p.depositor, p.denomination, p.passed, pc),
                abi.encode(p.salt, dl, p.batch, p.nonce, p.validUntilBlock)
            )
        );
    }

    function _digest(address t, PqzPoolPublicDeposit memory p) internal view returns (bytes32) {
        return MessageHashUtils.toTypedDataHash(_sep(t), _hashPub(p));
    }

    /// The registry accepts `ua`'s `poolAuth` (`_pqAuth()`) under the pool's purpose over `digest` only.
    function _allow(bytes32 ua, bytes32 digest) internal {
        vm.mockCallRevert(
            address(reg),
            abi.encodeWithSelector(IUARegistry.requireAuthorized.selector, ua, PURPOSE_PQZ_POOL),
            "another digest"
        );
        vm.mockCall(
            address(reg), abi.encodeCall(IUARegistry.requireAuthorized, (ua, PURPOSE_PQZ_POOL, digest, _pqAuth())), ""
        );
    }

    /// `units` public units of the test into `ua`'s UA-ledger balance.
    function _give(address t, bytes32 ua, uint256 units) internal {
        _public(NormalPqzToken(t), address(this), units);
        IUALedger(t).transferToUA(ua, units);
    }

    /// Signed (the mock), funded and sent.
    function _landPub(address t, PqzPoolPublicDeposit memory p) internal {
        _give(t, p.depositor, uint256(p.denomination) * SCALE);
        _send(t, p);
    }

    function _send(address t, PqzPoolPublicDeposit memory p) internal {
        _allow(p.depositor, _digest(t, p));
        IPqzPool(t).mtxPoolDepositPublic(p, _pqAuth());
    }

    /// The leaf the token must insert for `p` as deposit `n` (`leafOf`, checked against `notes.json` in `test_leaf_rows`).
    function _leafOf(address t, uint64 n, PqzPoolPublicDeposit memory p) internal view returns (PqzPoolDigest memory) {
        address h = IPqzPool(t).poolConfig().hashMatrix == 0 ? address(PqzPoolHashMds) : address(PqzPoolHashP2);
        return PqzPoolDepositLib.leafOf(IPqzPool(t).poolConstant(), n, p.denomination, p.passed, p.precommitment, h);
    }

    /// The public deposit row (k = 2, deposit 1) of fixture token `variant`: its arguments, its `APPEND`, its leaf and root.
    function _rowPub(string memory variant)
        internal
        view
        returns (PqzPoolPublicDeposit memory, bytes memory, bytes memory, PqzPoolDigest memory, PqzPoolDigest memory)
    {
        return _rowPubAt(variant, 2, 1);
    }

    /// `_rowPub` at row `k`, deposit and leaf `no`.
    function _rowPubAt(string memory variant, uint256 k, uint256 no)
        internal
        view
        returns (
            PqzPoolPublicDeposit memory p,
            bytes memory ain,
            bytes memory aout,
            PqzPoolDigest memory leaf,
            PqzPoolDigest memory root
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
        string memory r = string.concat(".tokens[", vm.toString(i), "].rows[", vm.toString(k), "]");
        assertEq(vm.parseJsonString(j, string.concat(r, ".entry")), "mtxPoolDepositPublic");
        string memory a = string.concat(r, ".args.");
        p.chainUid = vm.parseJsonBytes32(j, string.concat(a, "chainUid"));
        p.token = vm.parseJsonAddress(j, string.concat(a, "token"));
        p.depositor = vm.parseJsonBytes32(j, string.concat(a, "depositor"));
        p.denomination = uint64(vm.parseJsonUint(j, string.concat(a, "denomination")));
        p.passed = uint8(vm.parseJsonUint(j, string.concat(a, "passed")));
        p.precommitment.w0 = vm.parseJsonUint(j, string.concat(a, "precommitment.w0"));
        p.precommitment.w1 = vm.parseJsonUint(j, string.concat(a, "precommitment.w1"));
        p.salt = bytes16(vm.parseJsonBytes(j, string.concat(a, "salt")));
        p.delivery.kemScheme = uint8(vm.parseJsonUint(j, string.concat(a, "delivery.kemScheme")));
        p.delivery.kemCt = vm.parseJsonBytes(j, string.concat(a, "delivery.kemCt"));
        p.delivery.sealedNote = vm.parseJsonBytes(j, string.concat(a, "delivery.sealedNote"));
        p.delivery.creatorMemo = vm.parseJsonBytes(j, string.concat(a, "delivery.creatorMemo"));
        p.batch = vm.parseJsonUint(j, string.concat(a, "batch"));
        p.nonce = vm.parseJsonUint(j, string.concat(a, "nonce"));
        p.validUntilBlock = uint64(vm.parseJsonUint(j, string.concat(a, "validUntilBlock")));
        if (vm.keyExistsJson(j, string.concat(r, ".merkle[0]"))) {
            // an OFFCHAIN token's row has no op 13 call (the Solidity tree)
            ain = vm.parseJsonBytes(j, string.concat(r, ".merkle[0].input"));
            aout = vm.parseJsonBytes(j, string.concat(r, ".merkle[0].output"));
        }
        leaf.w0 = vm.parseJsonUint(j, string.concat(r, ".leaf.w0"));
        leaf.w1 = vm.parseJsonUint(j, string.concat(r, ".leaf.w1"));
        root.w0 = vm.parseJsonUint(j, string.concat(r, ".root.w0"));
        root.w1 = vm.parseJsonUint(j, string.concat(r, ".root.w1"));
        assertEq(vm.parseJsonUint(j, string.concat(r, ".depositNo")), no);
        assertEq(vm.parseJsonUint(j, string.concat(r, ".leafIndex")), no);
    }

    function _pack(uint256[] memory e) internal pure returns (PqzPoolDigest memory d) {
        d.w0 = e[0] << 192 | e[1] << 128 | e[2] << 64 | e[3];
        d.w1 = e[4] << 192 | e[5] << 128 | e[6] << 64 | e[7];
    }

    function _eq(PqzPoolDigest memory a, PqzPoolDigest memory b, string memory m) internal pure {
        assertEq(a.w0, b.w0, m);
        assertEq(a.w1, b.w1, m);
    }

    /// A pool token of kind 4 or 12 on `OFFCHAIN` (the Solidity tree), `CREATOR` or `LINEAGE`, auditor off.
    function _offTok(uint8 kind, bool creator) internal returns (address) {
        return _make(V(kind, true, 0, ALL, creator, false, false));
    }
}

/// @notice pqz-pool L2 Task 12 (PQP-0024, PQP-0009): the public deposit, no proof: `denomination · shieldScale` public units of
///         the depositor into `SHIELD_POOL`, the leaf `H_1(d_lo, d_hi, passed, label, precommitment)` computed and inserted,
///         the record `source = 2`, `status = 2`. The depositor's `poolAuth` over `PqzPoolPublicDeposit` (purpose `pqz-pool`)
///         is accepted by the registry mock on exactly its digest; its `(batch, nonce)` is the UA ledger's. Tokens whose tree
///         the script does not hold are `OFFCHAIN` (the Solidity tree); the `entries.json` row replays op 13. UNAUDITED.
contract PqzPoolDepositPublicTest is PqzPoolPublicBase {
    // ------------------------------------------------------------------ the leaf (PQP-0024, PQP-0011)

    /// `passed` 0 and 1: `notes.json`'s leaves `H_1(v_lo, v_hi, β, H_6(π; n), p)` (both matrices; `v` above 2^32, so both halves)
    /// by the token's leaf function; at the design set, the `entries.json` public row (`passed` 0) lands on a Cauchy and a
    /// Poseidon2 `PRECOMPILE` fixture token after its step 1 and step 2, with the row's leaf, index and root (op 13 replayed);
    /// on a `CREATOR` token `passed` 1 lands with the leaf of `passed` 1, not of 0.
    function test_leaf_rows() public {
        string memory j = vm.readFile(string.concat(_dir(), "notes.json"));
        for (uint256 k; k < 4; ++k) {
            string memory r = string.concat(".notes[", vm.toString(k), "]");
            uint256[] memory pa = vm.parseJsonUintArray(j, string.concat(r, ".pi"));
            uint256[6] memory pi = [pa[0], pa[1], pa[2], pa[3], pa[4], pa[5]];
            bool mds = keccak256(bytes(vm.parseJsonString(j, string.concat(r, ".matrix")))) == keccak256("mds");
            PqzPoolDigest memory got = PqzPoolDepositLib.leafOf(
                pi,
                uint64(vm.parseJsonUint(j, string.concat(r, ".depositNo"))),
                uint64(vm.parseJsonUint(j, string.concat(r, ".v"))),
                uint8(vm.parseJsonUint(j, string.concat(r, ".beta"))),
                _pack(vm.parseJsonUintArray(j, string.concat(r, ".p"))),
                mds ? address(PqzPoolHashMds) : address(PqzPoolHashP2)
            );
            _eq(got, _pack(vm.parseJsonUintArray(j, string.concat(r, ".leaf"))), r);
        }
        if (_set()) {
            V[2] memory vs = [_u0(), V(4, false, 1, ALL, false, false, true)];
            for (uint256 k; k < 2; ++k) {
                address t = _rowToken(vs[k]);
                Row memory w = _row2(_name(vs[k]));
                _arm(w);
                IPqzPool(t).mtxPoolDepositComplete(w.n, w.proof, noVerdict());
                (
                    PqzPoolPublicDeposit memory p,
                    bytes memory ain,
                    bytes memory aout,
                    PqzPoolDigest memory leaf,
                    PqzPoolDigest memory root
                ) = _rowPub(_name(vs[k]));
                assertEq(p.token, t, "the row's token");
                assertEq(p.depositor, alice, "the row's depositor");
                pq.loadRow(ain, aout);
                _give(t, alice, D1 * SCALE);
                vm.expectEmit(true, false, false, true, t);
                emit IPqzPool.PoolDeposited(1, 1, leaf);
                _send(t, p);
                assertEq(_pw(t, S_RING + 4), root.w0, "the row's root");
                assertEq(_pw(t, S_RING + 5), root.w1);
            }
        }
        address c = _offTok(4, true);
        PqzPoolPublicDeposit memory p0 = _pub(c, D1, 0, 90);
        _landPub(c, p0);
        PqzPoolPublicDeposit memory p1 = _pub(c, D1, 1, 90);
        PqzPoolDigest memory l1 = _leafOf(c, 1, p1);
        assertTrue(l1.w0 != _leafOf(c, 1, _pub(c, D1, 0, 90)).w0, "passed moves the leaf");
        _give(c, alice, D1 * SCALE);
        vm.expectEmit(true, false, false, true, c);
        emit IPqzPool.PoolDeposited(1, 1, l1);
        _send(c, p1);
    }

    // ------------------------------------------------------------------ the refusals, in PQP-0024's order

    /// Denominations off (the empty list): `PoolDenomination(d)`.
    function test_denominationsOff_refused() public {
        IFactoryToken.TokenConfig memory c = _cfg(MAX_SHIELDED);
        c.conf.maxShielded = MAX_SHIELDED;
        IFactoryToken.PqzPoolConfig memory p;
        (p.mode, p.maxFee) = (1, MAX_FEE);
        c.conf.pqzPool = p;
        address t = factory.createToken(IOpenFactory.TokenKind.NORMAL_PQZ, 1, abi.encode(c), "pub-no-denominations");
        _holders(t);
        assertTrue(IPqzPool(t).poolOn());
        PqzPoolPublicDeposit memory d = _pub(t, D1, 0, 91);
        _give(t, alice, D1 * SCALE);
        _allow(alice, _digest(t, d));
        vm.expectRevert(abi.encodeWithSelector(IPqzPool.PoolDenomination.selector, D1));
        IPqzPool(t).mtxPoolDepositPublic(d, _pqAuth());
    }

    /// A denomination not in the list: `PoolDenomination(d)`; the listed one lands (the control).
    function test_denominationNotListed() public {
        address t = _make(_off());
        PqzPoolPublicDeposit memory d = _pub(t, D1 + 1, 0, 92);
        _give(t, alice, (D1 + 1) * SCALE);
        _allow(alice, _digest(t, d));
        vm.expectRevert(abi.encodeWithSelector(IPqzPool.PoolDenomination.selector, D1 + 1));
        IPqzPool(t).mtxPoolDepositPublic(d, _pqAuth());
        _landPub(t, _pub(t, 1_000_000_000, 0, 92));
        assertEq(_depositCount(t), 1);
    }

    /// `passed = 2`: `PoolFieldForMode()` on a `CREATOR` token; `passed = 1` lands there (the control).
    function test_passed2_refused() public {
        address t = _offTok(4, true);
        PqzPoolPublicDeposit memory d = _pub(t, D1, 2, 93);
        _give(t, alice, D1 * SCALE);
        _allow(alice, _digest(t, d));
        vm.expectRevert(IPqzPool.PoolFieldForMode.selector);
        IPqzPool(t).mtxPoolDepositPublic(d, _pqAuth());
        _send(t, _pub(t, D1, 1, 93));
        assertEq(_depositCount(t), 1);
    }

    /// `passed = 1` under `LINEAGE`: `PoolFieldForMode()`; `passed = 0` lands there (the control).
    function test_passed1_underLineage_refused() public {
        address t = _offTok(4, false);
        PqzPoolPublicDeposit memory d = _pub(t, D1, 1, 94);
        _give(t, alice, D1 * SCALE);
        _allow(alice, _digest(t, d));
        vm.expectRevert(IPqzPool.PoolFieldForMode.selector);
        IPqzPool(t).mtxPoolDepositPublic(d, _pqAuth());
        _send(t, _pub(t, D1, 0, 94));
        assertEq(_depositCount(t), 1);
    }

    /// `poolAuth` by the depositor over exactly this struct: a signature the registry refuses for this digest (it accepts
    /// only the digest of the same struct with one field changed) is `AuthRejected()`; the struct's own lands.
    function test_authByDepositor_required() public {
        address t = _make(_off());
        PqzPoolPublicDeposit memory d = _pub(t, D1, 0, 95);
        _give(t, alice, D1 * SCALE);
        PqzPoolPublicDeposit memory e = _pub(t, D1, 0, 95);
        e.salt = bytes16(uint128(96));
        _allow(alice, _digest(t, e));
        vm.expectRevert(IPqzToken.AuthRejected.selector);
        IPqzPool(t).mtxPoolDepositPublic(d, _pqAuth());
        _allow(alice, _digest(t, d));
        IPqzPool(t).mtxPoolDepositPublic(d, _pqAuth());
        assertEq(_depositCount(t), 1);
    }

    /// A depositor that holds no PQZ key of the token's class (CTR-PQZ-0012: the registry keeps one only for a holder):
    /// `UAPqzHolder`, before the signature (the registry would accept it).
    function test_signerNotPqzHolder() public {
        address t = _make(_off());
        bytes32 x = nid(address(0xD0D0));
        PqzPoolPublicDeposit memory d = _pub(t, D1, 0, 97);
        d.depositor = x;
        _allow(x, _digest(t, d));
        vm.expectRevert(abi.encodeWithSelector(IUARegistry.UAPqzHolder.selector, x));
        IPqzPool(t).mtxPoolDepositPublic(d, _pqAuth());
    }

    /// `(batch, nonce)` from the UA ledger's nonce map: the landed deposit moves `mtxNonce(alice, 0)` to 1, and its replay
    /// (funded again) is `MetaTxBadNonce(1, 0)`; nonce 1 lands (the control).
    function test_nonceConsumed_replayRefused() public {
        address t = _make(_off());
        PqzPoolPublicDeposit memory d = _pub(t, D1, 0, 98);
        _landPub(t, d);
        assertEq(NormalPqzToken(t).mtxNonce(alice, 0), 1, "the lane's nonce consumed");
        _give(t, alice, D1 * SCALE);
        vm.expectRevert(abi.encodeWithSelector(IMetaTx.MetaTxBadNonce.selector, 1, 0));
        IPqzPool(t).mtxPoolDepositPublic(d, _pqAuth());
        _send(t, _pub(t, D1, 0, 98));
        assertEq(_depositCount(t), 2);
    }

    /// Kind 12: a frozen depositor is `Frozen(depositor)`; unfrozen, the same deposit lands.
    function test_frozenDepositor_refused() public {
        address t = _offTok(12, false);
        PqzPoolPublicDeposit memory d = _pub(t, D1, 0, 99);
        _give(t, alice, D1 * SCALE);
        _allow(alice, _digest(t, d));
        vm.prank(issuer);
        IRegulatedToken(t).freeze(alice, REF, 0, EnvKit.codeUidOf(t));
        vm.expectRevert(abi.encodeWithSelector(IRegulatedToken.Frozen.selector, alice));
        IPqzPool(t).mtxPoolDepositPublic(d, _pqAuth());
        vm.prank(issuer);
        IRegulatedToken(t).unfreeze(alice, REF, EnvKit.codeUidOf(t));
        IPqzPool(t).mtxPoolDepositPublic(d, _pqAuth());
        assertEq(_depositCount(t), 1);
    }

    /// `maxShielded` as `mtxShield`: one unit of room short, both are `AmountOutOfRange(d, room)`; with the room, it lands.
    function test_maxShielded_asMtxShield() public {
        address t = _make(_off());
        uint256 room = D1 - 1;
        vm.store(t, bytes32(PQZ_ROOT + 4), bytes32(NormalPqzToken(t).totalShielded() + room)); // maxShielded
        PqzPoolPublicDeposit memory d = _pub(t, D1, 0, 100);
        _give(t, alice, D1 * SCALE);
        _allow(alice, _digest(t, d));
        vm.expectRevert(abi.encodeWithSelector(IPqzToken.AmountOutOfRange.selector, D1, room));
        IPqzPool(t).mtxPoolDepositPublic(d, _pqAuth());
        _public(NormalPqzToken(t), address(this), D1 * SCALE);
        vm.expectRevert(abi.encodeWithSelector(IPqzToken.AmountOutOfRange.selector, D1, room));
        NormalPqzToken(t).mtxShield(alice, D1);
        vm.store(t, bytes32(PQZ_ROOT + 4), bytes32(NormalPqzToken(t).totalShielded() + D1));
        IPqzPool(t).mtxPoolDepositPublic(d, _pqAuth());
        assertEq(NormalPqzToken(t).totalShielded(), NormalPqzToken(t).maxShielded(), "the room filled");
    }

    /// The depositor's public balance one unit short: the ledger's `UAInsufficientBalance`; one unit more lands.
    function test_balanceShort() public {
        address t = _make(_off());
        uint256 units = D1 * SCALE;
        uint256 have = IUALedger(t).balanceOfUA(alice);
        PqzPoolPublicDeposit memory d = _pub(t, D1, 0, 101);
        _give(t, alice, units - 1 - have);
        _allow(alice, _digest(t, d));
        vm.expectRevert(abi.encodeWithSelector(IUALedger.UAInsufficientBalance.selector, alice, units - 1, units));
        IPqzPool(t).mtxPoolDepositPublic(d, _pqAuth());
        _give(t, alice, 1);
        IPqzPool(t).mtxPoolDepositPublic(d, _pqAuth());
        assertEq(IUALedger(t).balanceOfUA(alice), 0);
    }

    /// `depositCount < 2^32`: number `2^32 − 1` lands, the next is `PoolDepositsFull()`.
    function test_depositsFull() public {
        address t = _make(_off());
        bytes32 s = bytes32(ROOT + S_DEPOSIT_COUNT);
        vm.store(t, s, bytes32((uint256(vm.load(t, s)) & ~uint256(type(uint64).max)) | (2 ** 32 - 1)));
        _landPub(t, _pub(t, D1, 0, 102));
        assertEq(_depositCount(t), 2 ** 32);
        PqzPoolPublicDeposit memory d = _pub(t, D1, 0, 103);
        _give(t, alice, D1 * SCALE);
        _allow(alice, _digest(t, d));
        vm.expectRevert(IPqzPool.PoolDepositsFull.selector);
        IPqzPool(t).mtxPoolDepositPublic(d, _pqAuth());
    }

    /// A free slot: at `nextIndex = 2^32 − 1` the deposit lands in the last leaf; the next is `TreeFull()`.
    function test_treeFull() public {
        address t = _make(_off());
        vm.store(t, bytes32(ROOT), bytes32(uint256(2 ** 32 - 1)));
        _landPub(t, _pub(t, D1, 0, 104));
        assertEq(uint64(_pw(t, 0)), 2 ** 32, "nextIndex full");
        PqzPoolPublicDeposit memory d = _pub(t, D1, 0, 105);
        _give(t, alice, D1 * SCALE);
        _allow(alice, _digest(t, d));
        vm.expectRevert(IPqzPool.TreeFull.selector);
        IPqzPool(t).mtxPoolDepositPublic(d, _pqAuth());
    }

    /// Each delivery length one off (`kemCt`, `sealedNote`, `creatorMemo`, each way): `DeliveryMalformed()`; the populated
    /// form lands (the control).
    function test_publicDeposit_deliveryMalformed() public {
        address t = _make(_off());
        uint256[6] memory len = [uint256(1599), 1601, 132, 134, 80, 82];
        for (uint256 i; i < 6; ++i) {
            PqzPoolPublicDeposit memory d = _pub(t, D1, 0, 106);
            d.delivery = _dFull(i);
            if (i < 2) d.delivery.kemCt = _blob(i, len[i]);
            else if (i < 4) d.delivery.sealedNote = _blob(i, len[i]);
            else d.delivery.creatorMemo = _blob(i, len[i]);
            _give(t, alice, D1 * SCALE);
            _allow(alice, _digest(t, d));
            vm.expectRevert(IPqzPool.DeliveryMalformed.selector);
            IPqzPool(t).mtxPoolDepositPublic(d, _pqAuth());
        }
        PqzPoolPublicDeposit memory ok = _pub(t, D1, 0, 106);
        ok.delivery = _dFull(7);
        _send(t, ok);
        assertEq(_depositCount(t), 1);
    }

    // ------------------------------------------------------------------ the effects

    /// `denomination · shieldScale` public units from the depositor into `SHIELD_POOL`, `totalShielded + denomination`, the
    /// record (`source = 2`, `status = 2`, `commitment = precommitment`, the leaf's index, the denomination, the salt; no
    /// `entryRef`), the per-UA list, the leaf at its index, `PoolDeposited`; no delivery record for the empty form.
    function test_lands() public {
        address t = _make(_off());
        PqzPoolPublicDeposit memory d = _pub(t, D1, 0, 107);
        _give(t, alice, D1 * SCALE);
        uint256 pool = IERC20(t).balanceOf(MetaTxLib.SHIELD_POOL);
        uint256 ts = NormalPqzToken(t).totalShielded();
        PqzPoolDigest memory leaf = _leafOf(t, 0, d);
        vm.expectEmit(true, false, false, true, t);
        emit IPqzPool.PoolDeposited(0, 0, leaf);
        _send(t, d);
        assertEq(IERC20(t).balanceOf(MetaTxLib.SHIELD_POOL), pool + D1 * SCALE, "into SHIELD_POOL");
        assertEq(IUALedger(t).balanceOfUA(alice), 0, "out of the depositor");
        assertEq(NormalPqzToken(t).totalShielded(), ts + D1, "totalShielded");
        assertEq(_depositCount(t), 1);
        assertEq(bytes32(_depositWord(t, 0, 0)), alice, "depositor");
        assertEq(_depositWord(t, 0, 1), 0, "no entryRef");
        assertEq(_depositWord(t, 0, 2), d.precommitment.w0, "commitment = precommitment");
        assertEq(_depositWord(t, 0, 3), d.precommitment.w1);
        assertEq(uint128(_depositWord(t, 0, 4)), uint128(d.salt), "salt");
        uint256 w5 = _depositWord(t, 0, 5);
        assertEq(uint64(w5), D1, "denomination");
        assertEq(uint32(w5 >> 64), 0, "leafIndex");
        assertEq(uint8(w5 >> 96), 2, "source 2");
        assertEq(uint8(w5 >> 104), 2, "status 2");
        assertEq(uint256(vm.load(t, bytes32(_at(uint256(alice), S_DEPOSITS_OF)))), 1, "depositsOf(alice) length");
        assertEq(uint64(_pw(t, 0)), 1, "nextIndex");
        assertEq(uint256(vm.load(t, bytes32(_at(0, S_LEAVES)))), leaf.w0, "leaves[0]");
        assertEq(uint64(_pw(t, S_DEPOSIT_COUNT) >> 64), 0, "no delivery record");
    }

    /// Kind 12 under `PAUSE`: `TokenPaused(until)`; after the pause the same deposit lands.
    function test_paused_refuses() public {
        address t = _offTok(12, false);
        PqzPoolPublicDeposit memory d = _pub(t, D1, 0, 108);
        _give(t, alice, D1 * SCALE);
        _allow(alice, _digest(t, d));
        uint64 until = uint64(block.timestamp + 1 days);
        vm.prank(issuer);
        IRegulatedToken(t).pause(REF, until, EnvKit.codeUidOf(t));
        vm.expectRevert(abi.encodeWithSelector(IRegulatedToken.TokenPaused.selector, until));
        IPqzPool(t).mtxPoolDepositPublic(d, _pqAuth());
        vm.warp(until + 1);
        IPqzPool(t).mtxPoolDepositPublic(d, _pqAuth());
        assertEq(_depositCount(t), 1);
    }

    // ------------------------------------------------------------------ re-entry (Part C)

    /// The public deposit called from inside another entry of the token (a wrapped `OFFCHAIN` pool token's leg re-entering
    /// from `mtxWrapShield`) is `Reentrancy()`; the harness disarmed, the same call lands (`HookLeg`, Task 10's harness).
    function test_reentry_refused() public {
        _releaseWrapped();
        HookLeg hook = new HookLeg();
        (vMode, vUA, vOwnKey) = (PqzCore.OFFCHAIN, nid(address(0x0FF5EE)), true);
        IFactoryToken.TokenConfig memory c = _cfg(MAX_SHIELDED);
        (vMode, vUA, vOwnKey) = (0, bytes32(0), false);
        c.features = (1 << GovernanceBits.PAYABLE);
        (c.lockedFeatures, c.roles.minter) = (0, 0);
        c.legs = new IFactoryToken.Leg[](1);
        c.legs[0] = IFactoryToken.Leg(address(hook), 1, 1);
        IFactoryToken.PqzPoolConfig memory p;
        (p.mode, p.maxFee) = (1, MAX_FEE);
        p.denominations = new uint64[](1);
        p.denominations[0] = D1;
        c.conf.pqzPool = p;
        address t = factory.createToken(IOpenFactory.TokenKind.WRAPPED_PQZ, 1, abi.encode(c), "hook-pool-pub");
        _holders(t);
        hook.mint(address(this), 4 * D1 * SCALE);
        hook.approve(t, type(uint256).max);
        WrappedPqzToken(payable(t)).wrapToUA(address(hook), D1 * SCALE, alice);
        PqzPoolPublicDeposit memory d = _pub(t, D1, 0, 109);
        _allow(alice, _digest(t, d));
        hook.arm(t, abi.encodeCall(IPqzPool.mtxPoolDepositPublic, (d, _pqAuth())));
        vm.expectRevert(IMetaTx.Reentrancy.selector);
        WrappedPqzToken(payable(t)).mtxWrapShield(address(hook), SCALE, bob);
        assertEq(_depositCount(t), 0);
        hook.arm(address(0), "");
        IPqzPool(t).mtxPoolDepositPublic(d, _pqAuth());
        assertEq(_depositCount(t), 1);
    }
}
