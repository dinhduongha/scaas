// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {IERC5267} from "@openzeppelin/contracts/interfaces/IERC5267.sol";
import {IOpenFactory} from "../../../src/factory/IOpenFactory.sol";
import {IFactoryToken} from "../../../src/factory/IFactoryToken.sol";
import {GovernanceBits} from "../../../src/governance/GovernanceBits.sol";
import {MetaTxLib} from "../../../src/common/MetaTxLib.sol";
import {IUARegistry} from "../../../src/ua/IUARegistry.sol";
import {UAKinds} from "../../../src/ua/UAKinds.sol";
import {IRegulatedToken} from "../../../src/regulated/IRegulatedToken.sol";
import {ComplianceRegistry} from "../../../src/regulated/ComplianceRegistry.sol";
import {WrappedToken} from "../../../src/metatx/WrappedToken.sol";
import {NormalZetherToken} from "../../../src/zether/NormalZetherToken.sol";
import {IZetherToken} from "../../../src/zether/IZetherToken.sol";
import {IZetherPool} from "../../../src/zether/pool/IZetherPool.sol";
import {poolGasRow} from "../../gas/SdkGasConfZetherPool.sol";
import {PoseidonBls} from "../../../src/zether/pool/PoseidonBls.sol";
import {ZetherPoolTypes} from "../../../src/zether/pool/ZetherPoolTypes.sol";
import {ZetherPoolStore} from "../../../src/zether/pool/ZetherPoolStore.sol";
import {EnvKit} from "../../helpers/EnvKit.sol";
import {nid} from "../../helpers/Ids.sol";
import {Holder} from "../../as/helpers/RegFixture.sol";
import {PoolFixture} from "./harness/PoolFixture.sol";

/// @notice zether-pool L2 Task 17 (anonymity contract spec §5.2, ZAP-0017, ZAP-0018, ZAP-0010, ZAP-0012, ZAP-0045): the public
///         deposit on kinds 2, 3, 10, 11. The accepted deposit (the leaf computed on chain by the vector's formula, the
///         record, `depositLabels`, `totalShielded` and `SHIELD_POOL` moved, the nonce); each check of ZAP-0017 in its
///         order, two faults per row (the earlier check's error wins); the room exactly and one over with nothing moved;
///         on kinds 10 / 11 `PAUSE` in its place, `_regSender` (`Frozen`, `Denied`) and `_regReceiver`
///         (`NotEligible`) on the depositor, both before the signature; a native id and an `msig` depositor. UNAUDITED.
contract PoolDepositPublicTest is PoolFixture {
    bytes32 constant DOMAIN_TH =
        keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract,bytes32 salt)");
    bytes32 constant TH_PUBLIC = keccak256(
        "ZetherPoolDepositPublic(bytes32 chainUid,bytes32 depositor,uint64 denomination,bytes32 rightPair,bytes16 salt,uint64 nonce,bytes32 deliveryHash,uint64 validUntilBlock)"
    );
    uint64 constant D1 = 1000;
    uint64 constant D2 = 5000;
    uint256 constant DK = 0xD3B0517;
    uint256 constant R = ZetherPoolTypes.R;
    bytes32 constant RIGHT = 0x1f49a03170d9e40b097162b9a1f47365c34752511bc60ac708251de951ea2d85; // notes.json leaves[0]
    bytes16 constant SALT = bytes16(uint128(0x5a17));
    bytes32 constant REF = bytes32(uint256(0x5EF));
    uint64 constant SANCTIONED = 1 << 16;
    uint256 constant REG = (1 << GovernanceBits.FREEZE) | (1 << GovernanceBits.FORCE) | (1 << GovernanceBits.PAUSE)
        | (1 << GovernanceBits.RECORD);

    address dAddr;
    bytes32 dep;
    uint256 saltN;
    address issuer;
    address compliance;
    ComplianceRegistry creg;
    address attester = address(0xA77E);

    struct Call {
        bytes32 depositor;
        uint64 denomination;
        bytes32 rightPair;
        bytes16 salt;
        uint64 nonce;
        ZetherPoolTypes.ZetherPoolDelivery delivery;
        uint64 validUntilBlock;
        IUARegistry.UASig auth;
    }

    function setUp() public {
        _poolStack();
        dAddr = vm.addr(DK);
        dep = nid(dAddr);
        issuer = address(new Holder());
        compliance = address(new Holder());
        address cadmin = address(new Holder());
        creg = new ComplianceRegistry(nid(cadmin), address(0), bytes32(uint256(0x5EC0)));
        vm.prank(cadmin);
        creg.setKycProvider(nid(attester), true, EnvKit.regUidOf(address(creg)));
    }

    // ------------------------------------------------------------------ the fixture

    /// A kind-`k` token over the pool verifier set: `CUSTOM` with `D1`, `D2` (`mode` 1; 3: `CREATOR`, `CHAIN_DERIVED`), or
    /// `DEFAULT` / `OFF` (`mode` 0 / 2, no denominations); `maxShielded` `max`; `extra` regulated features on kinds 10 / 11.
    function _token(uint8 k, uint8 mode, uint256 max, uint256 extra) internal returns (address t) {
        IFactoryToken.ZetherPoolConfig memory z = _zp(mode == 3 ? 1 : mode);
        if (mode == 3) (z.ragequitMode, z.associationMode) = (1, 1);
        if (mode == 1 || mode == 3) {
            z.denominations = new uint64[](2);
            (z.denominations[0], z.denominations[1]) = (D1, D2);
        }
        IFactoryToken.TokenConfig memory c = _pcfg(k, false, z);
        c.conf.maxShielded = max;
        if (k >= 10) {
            c.lockedFeatures = 0;
            c.admin = nid(address(0x0A11));
            c.grantDelay = 1 days;
            c.features |= REG | extra;
            (c.roles.issuer, c.roles.compliance) = (nid(issuer), nid(compliance));
            c.reg.termsHash = keccak256("terms");
            if (extra & (1 << GovernanceBits.KYC) != 0) {
                (c.reg.complianceRegistry, c.reg.deniedFlags) = (address(creg), SANCTIONED);
            }
            if (k == 11) c.features = (1 << GovernanceBits.PAYABLE) | (c.features & ~uint256(0x1F));
        }
        t = factory.createToken(IOpenFactory.TokenKind(k), _release(k, SET_OK), abi.encode(c), bytes32(++saltN));
    }

    function _plain() internal returns (address t) {
        t = _token(2, 1, uint256(1) << 40, 0);
        _units(t, 2, dAddr, 100_000 * SCALE);
    }

    /// `units` public units to `to`: a mint (kinds 2, 10) or a wrap of `leg` (kinds 3, 11).
    function _units(address t, uint8 k, address to, uint256 units) internal {
        if (k == 2 || k == 10) {
            NormalZetherToken(t).mint(to, units, EnvKit.codeUidOf(t));
            return;
        }
        leg.mint(address(this), units);
        leg.approve(t, units);
        WrappedToken(payable(t)).wrap(address(leg), units);
        NormalZetherToken(t).transfer(to, units);
    }

    function _empty() internal pure returns (ZetherPoolTypes.ZetherPoolDelivery memory d) {}

    function _digest(address t, Call memory c) internal view returns (bytes32) {
        (, string memory name, string memory v, uint256 cid, address vc, bytes32 uid,) = IERC5267(t).eip712Domain();
        bytes32 dom = keccak256(abi.encode(DOMAIN_TH, keccak256(bytes(name)), keccak256(bytes(v)), cid, vc, uid));
        bytes32 dh = c.delivery.kemScheme == 0 && c.delivery.kemCt.length == 0 && c.delivery.sealedNote.length == 0
            && c.delivery.creatorMemo.length == 0
            ? bytes32(0)
            : keccak256(abi.encode(c.delivery));
        bytes32 sh = keccak256(
            bytes.concat(
                abi.encode(TH_PUBLIC, uid, c.depositor, c.denomination, c.rightPair),
                abi.encode(c.salt, c.nonce, dh, c.validUntilBlock)
            )
        );
        return keccak256(abi.encodePacked("\x19\x01", dom, sh));
    }

    /// The native depositor's signature (`DK`) over `c` on `t`.
    function _sign(address t, Call memory c) internal view {
        (uint8 v, bytes32 r, bytes32 s) =
            vm.sign(DK, reg.uaAuthDigest(c.depositor, ZetherPoolTypes.PURPOSE_ZETHER_POOL, _digest(t, c)));
        c.auth.signature = abi.encodePacked(r, s, v);
    }

    /// A signed call of `denomination` with the depositor's current nonce.
    function _call(address t, uint64 denomination) internal view returns (Call memory c) {
        c.depositor = dep;
        c.denomination = denomination;
        c.rightPair = RIGHT;
        c.salt = SALT;
        c.nonce = IZetherPool(t).poolNonce(dep);
        c.validUntilBlock = uint64(block.number + 10);
        _sign(t, c);
    }

    function _send(address t, Call memory c) internal returns (bytes32) {
        return IZetherPool(t)
            .mtxPoolDepositPublic(
                c.depositor, c.denomination, c.rightPair, c.salt, c.nonce, c.delivery, c.validUntilBlock, c.auth
            );
    }

    function _expect(address t, Call memory c, bytes memory err) internal {
        vm.expectRevert(err);
        _send(t, c);
    }

    function _label(address t, bytes32 depositor, uint64 nonce) internal view returns (bytes32) {
        (,,,,, bytes32 uid,) = IERC5267(t).eip712Domain();
        return
            bytes32(uint256(keccak256(abi.encode(ZetherPoolTypes.LABEL_TAG, uid, t, depositor, uint8(2), nonce))) % R);
    }

    function _leaf(uint64 d, bytes32 label, bytes32 right) internal pure returns (bytes32) {
        return bytes32(
            PoseidonBls.hash2(PoseidonBls.LEAF, PoseidonBls.hash2(PoseidonBls.PAIR, d, uint256(label)), uint256(right))
        );
    }

    // ------------------------------------------------------------------ the accepted deposit

    /// The leaf formula against notes.json's first leaf row: `hash2(LEAF, hash2(PAIR, v, label), right)`.
    function test_leafFormulaEqualsVector() public view {
        string memory n = vm.readFile(string.concat(vm.projectRoot(), "/../vectors/zether-pool/notes.json"));
        assertEq(
            _leaf(
                uint64(vm.parseJsonUint(n, ".leaves[0].v")),
                vm.parseJsonBytes32(n, ".leaves[0].label"),
                vm.parseJsonBytes32(n, ".leaves[0].right")
            ),
            vm.parseJsonBytes32(n, ".leaves[0].leaf")
        );
        assertEq(vm.parseJsonBytes32(n, ".leaves[0].right"), RIGHT);
    }

    /// zether-pool L2 Task 32 (ZAP-0080's public-deposit rows): regular and state apart (`poolGasRow`), the native
    /// depositor's signature: kind 2 `CUSTOM` `ALL`, the token's first deposit (the note tree's first insert) and the next;
    /// kind 10 with `CREATOR` and `CHAIN_DERIVED` (the association insert), first and next.
    function test_sdkGas_depositPublic() public {
        address t = _plain();
        _gasRow("zether_mtxPoolDepositPublic_fresh_all_first", t, D2);
        _gasRow("zether_mtxPoolDepositPublic_fresh_all", t, D2);
        t = _token(10, 3, uint256(1) << 40, 0);
        _units(t, 10, dAddr, 10_000 * SCALE);
        _gasRow("zether_mtxPoolDepositPublic_fresh_chain_derived_first", t, D1);
        _gasRow("zether_mtxPoolDepositPublic_fresh_chain_derived", t, D1);
    }

    function _gasRow(string memory key, address t, uint64 d) internal {
        Call memory c = _call(t, d);
        _send(t, c);
        poolGasRow(
            key,
            abi.encodeCall(
                IZetherPool.mtxPoolDepositPublic,
                (c.depositor, c.denomination, c.rightPair, c.salt, c.nonce, c.delivery, c.validUntilBlock, c.auth)
            )
        );
    }

    function test_acceptedDeposit() public {
        address t = _plain();
        Call memory c = _call(t, D2);
        bytes32 want = _label(t, dep, 0);
        bytes32 leaf = _leaf(D2, want, RIGHT);
        uint256 bal = NormalZetherToken(t).balanceOf(dAddr);
        vm.expectEmit(true, true, false, true, t);
        emit IZetherPool.PoolDeposited(want, dep, 0, 2, bytes32(0));
        bytes32 label = _send(t, c);
        assertEq(label, want, "label (ZAP-24)");
        IZetherPool p = IZetherPool(t);
        ZetherPoolTypes.ZetherPoolDepositRecord memory r = p.poolDeposit(label);
        assertEq(r.depositor, dep);
        assertEq(r.entryRef, 0);
        assertEq(r.denomination, D2);
        assertEq(r.salt, SALT);
        assertEq(r.leafIndex, 0);
        assertEq(r.depositIndex, 0);
        assertEq(r.source, 2);
        assertFalse(r.excluded);
        assertEq(r.sendCounter, 0, "no sender counter on a public deposit");
        assertEq(p.poolNonce(dep), 1, "nonce + 1");
        assertEq(p.poolDepositCount(), 1, "depositLabels appended");
        assertEq(p.poolNextIndex(), 1);
        bytes32[] memory ls = p.poolLeaves(0, 100);
        assertEq(ls.length, 1);
        assertEq(ls[0], leaf, "the leaf computed on chain");
        (bytes32[30] memory roots, uint64 rc) = p.poolRoots();
        assertEq(rc, 2, "the empty root, then the deposit's");
        assertTrue(roots[1] != 0 && roots[1] != roots[0]);
        assertEq(IZetherToken(t).totalShielded(), D2);
        assertEq(NormalZetherToken(t).balanceOf(dAddr), bal - D2 * SCALE);
        assertEq(NormalZetherToken(t).balanceOf(MetaTxLib.SHIELD_POOL), D2 * SCALE);
        // the record's three slots: `depositor`, `ref = denomination ‖ salt`, the packed word
        bytes32 base = keccak256(abi.encode(label, uint256(ZetherPoolStore.SLOT) + 72));
        assertEq(vm.load(t, base), dep);
        assertEq(vm.load(t, bytes32(uint256(base) + 1)), bytes32((uint256(D2) << 192) | (uint256(uint128(SALT)) << 64)));
        assertEq(uint256(vm.load(t, bytes32(uint256(base) + 2))), uint256(2) << 64);
        // a second deposit: the next nonce, the next position
        c = _call(t, D1);
        bytes32 l2 = _send(t, c);
        assertEq(l2, _label(t, dep, 1));
        assertEq(p.poolDeposit(l2).leafIndex, 1);
        assertEq(p.poolDeposit(l2).depositIndex, 1);
        assertEq(p.poolDeposit(l2).sendCounter, 0, "its nonce is not a sender counter");
        assertEq(p.poolNonce(dep), 2);
    }

    /// No leaf argument exists: the entry's signature, and the leaf the contract's own `denomination` and `label`.
    function test_leafComputedOnChain() public {
        assertEq(
            IZetherPool.mtxPoolDepositPublic.selector,
            bytes4(
                keccak256(
                    "mtxPoolDepositPublic(bytes32,uint64,bytes32,bytes16,uint64,(uint8,bytes,bytes,bytes),uint64,(bytes,bytes,(uint16,(uint16,bytes)[],bytes)[]))"
                )
            )
        );
        address t = _plain();
        bytes32 label = _send(t, _call(t, D1));
        assertEq(IZetherPool(t).poolLeaves(0, 1)[0], _leaf(D1, label, RIGHT));
    }

    /// A delivery is stored with its leaf; `CHAIN_DERIVED` (kind 10, a `CREATOR` pool) inserts the association leaf.
    function test_deliveryAndAssociation() public {
        address t = _token(10, 3, uint256(1) << 40, 0);
        _units(t, 10, dAddr, 10_000 * SCALE);
        Call memory c = _call(t, D1);
        c.delivery = ZetherPoolTypes.ZetherPoolDelivery(1, new bytes(1600), new bytes(93), new bytes(49));
        c.delivery.kemCt[0] = 0x11;
        c.delivery.creatorMemo[0] = 0x22;
        _sign(t, c);
        bytes32 label = _send(t, c);
        assertEq(IZetherPool(t).poolDeliveryCount(), 1);
        ZetherPoolTypes.ZetherPoolDeliveryRecord[] memory dr = IZetherPool(t).poolDeliveries(0, 1);
        assertEq(dr[0].leafIndex, 0);
        assertEq(keccak256(abi.encode(dr[0].delivery)), keccak256(abi.encode(c.delivery)));
        // `CHAIN_DERIVED`: the association window holds the empty root and the deposit's (`assocWindow`, slot 138)
        uint256 w = uint256(vm.load(t, bytes32(uint256(ZetherPoolStore.SLOT) + 138)));
        assertEq(uint32(w >> 32), 2, "assocWindow");
        assertEq(IZetherPool(t).poolDeposit(label).depositor, dep);
    }

    /// ZAP-0084: typed_ops.json's `ZetherPoolDepositPublic` row (the node's and the clients' row) is this entry's: its type string
    /// and typehash the signed struct's, its struct hash the message's words, its `deliveryHash` the hash of the delivery the
    /// call takes (`extra.delivery`), its calldata `mtxPoolDepositPublic` over the message and that delivery.
    function test_typedOpsRow() public view {
        string memory j = vm.readFile(string.concat(vm.projectRoot(), "/../vectors/typed/typed_ops.json"));
        string memory o = ".ops.ZetherPoolDepositPublic";
        string memory m = string.concat(o, ".message");
        string memory x = string.concat(o, ".domains.zether.extra.delivery");
        assertEq(vm.parseJsonBytes32(j, string.concat(o, ".typehash")), TH_PUBLIC, "typehash");
        ZetherPoolTypes.ZetherPoolDelivery memory d = ZetherPoolTypes.ZetherPoolDelivery(
            uint8(vm.parseJsonUint(j, string.concat(x, ".kemScheme"))),
            vm.parseJsonBytes(j, string.concat(x, ".kemCt")),
            vm.parseJsonBytes(j, string.concat(x, ".sealedNote")),
            vm.parseJsonBytes(j, string.concat(x, ".creatorMemo"))
        );
        assertEq(vm.parseJsonBytes32(j, string.concat(m, ".deliveryHash")), keccak256(abi.encode(d)), "deliveryHash");
        Call memory c;
        (c.depositor, c.denomination, c.rightPair) =
        (
            vm.parseJsonBytes32(j, string.concat(m, ".depositor")),
            uint64(vm.parseJsonUint(j, string.concat(m, ".denomination"))),
            vm.parseJsonBytes32(j, string.concat(m, ".rightPair"))
        );
        (c.salt, c.nonce, c.validUntilBlock) =
        (
            bytes16(vm.parseJsonBytes(j, string.concat(m, ".salt"))),
            uint64(vm.parseJsonUint(j, string.concat(m, ".nonce"))),
            uint64(vm.parseJsonUint(j, string.concat(m, ".validUntilBlock")))
        );
        bytes32 sh = keccak256(
            bytes.concat(
                abi.encode(
                    TH_PUBLIC, vm.parseJsonBytes32(j, string.concat(m, ".chainUid")), c.depositor, c.denomination
                ),
                abi.encode(c.rightPair, c.salt, c.nonce, keccak256(abi.encode(d)), c.validUntilBlock)
            )
        );
        assertEq(sh, vm.parseJsonBytes32(j, string.concat(o, ".structHash")), "structHash");
        c.auth.signature = vm.parseJsonBytes(j, string.concat(o, ".domains.zether.signature"));
        assertEq(
            abi.encodeCall(
                IZetherPool.mtxPoolDepositPublic,
                (c.depositor, c.denomination, c.rightPair, c.salt, c.nonce, d, c.validUntilBlock, c.auth)
            ),
            vm.parseJsonBytes(j, string.concat(o, ".domains.zether.calldata")),
            "calldata"
        );
    }

    // ------------------------------------------------------------------ ZAP-0017's order, two faults per row

    function test_check_poolDisabled_beforeExpiry() public {
        address t = _token(2, 2, uint256(1) << 40, 0);
        Call memory c = _call(t, D1);
        c.validUntilBlock = uint64(block.number - 1);
        _expect(t, c, abi.encodeWithSelector(IZetherPool.PoolDisabled.selector));
    }

    function test_check_expired_beforeDenominationsOff() public {
        address t = _token(2, 0, uint256(1) << 40, 0); // DEFAULT: on, no denominations
        assertTrue(IZetherPool(t).poolOn());
        Call memory c = _call(t, D1);
        vm.roll(block.number + 20);
        _expect(t, c, abi.encodeWithSelector(IZetherPool.Expired.selector, c.validUntilBlock));
        c.validUntilBlock = uint64(block.number);
        _expect(t, c, abi.encodeWithSelector(IZetherPool.PublicDepositsOff.selector));
    }

    function test_check_denominationUnknown_beforeNotAField() public {
        address t = _plain();
        Call memory c = _call(t, 7);
        c.rightPair = bytes32(R);
        _expect(t, c, abi.encodeWithSelector(IZetherPool.DenominationUnknown.selector));
    }

    function test_check_room_beforeNotAField() public {
        address t = _token(2, 1, 6000, 0);
        _units(t, 2, dAddr, 100_000 * SCALE);
        _send(t, _call(t, D2));
        Call memory c = _call(t, D2);
        c.rightPair = bytes32(R);
        _expect(t, c, abi.encodeWithSelector(IZetherToken.AmountOutOfRange.selector, uint256(D2), uint256(1000)));
    }

    function test_check_notAField_beforeNonce() public {
        address t = _plain();
        Call memory c = _call(t, D1);
        (c.rightPair, c.nonce) = (bytes32(R), 9);
        _expect(t, c, abi.encodeWithSelector(IZetherPool.NotAField.selector));
        c.rightPair = bytes32(R - 1);
        _expect(t, c, abi.encodeWithSelector(IZetherPool.PoolNonce.selector));
    }

    function test_check_nonce_beforeDelivery() public {
        address t = _plain();
        Call memory c = _call(t, D1);
        c.nonce = 1;
        c.delivery.kemScheme = 2;
        _expect(t, c, abi.encodeWithSelector(IZetherPool.PoolNonce.selector));
        c.nonce = 0;
        _expect(t, c, abi.encodeWithSelector(IZetherPool.DeliveryMalformed.selector));
    }

    /// A `LINEAGE` pool refuses a creator memo; `LabelTaken` before the signature (a record planted at the label).
    function test_check_delivery_beforeLabel_label_beforeSignature() public {
        address t = _plain();
        Call memory c = _call(t, D1);
        bytes32 label = _label(t, dep, 0);
        bytes32 base = keccak256(abi.encode(label, uint256(ZetherPoolStore.SLOT) + 72));
        vm.store(t, bytes32(uint256(base) + 2), bytes32(uint256(1) << 64));
        assertEq(IZetherPool(t).poolDeposit(label).source, 1, "the planted record");
        c.delivery = ZetherPoolTypes.ZetherPoolDelivery(1, new bytes(1600), new bytes(93), new bytes(49));
        _expect(t, c, abi.encodeWithSelector(IZetherPool.DeliveryMalformed.selector));
        c.delivery = _empty();
        c.auth.signature[0] ^= 0x01;
        _expect(t, c, abi.encodeWithSelector(IZetherPool.LabelTaken.selector));
    }

    function test_check_signature() public {
        address t = _plain();
        Call memory c = _call(t, D1);
        c.salt = bytes16(uint128(0xBAD)); // the signed salt differs
        _expect(t, c, abi.encodeWithSelector(IUARegistry.UAUnauthorized.selector, dep));
    }

    /// The room exactly (accepted), then one over: `AmountOutOfRange`, the nonce, balances and tree unchanged.
    function test_roomExactAndOneOver() public {
        address t = _token(2, 1, 6000, 0);
        _units(t, 2, dAddr, 100_000 * SCALE);
        _send(t, _call(t, D2));
        _send(t, _call(t, D1)); // 1000 = the room left, exactly
        assertEq(IZetherToken(t).totalShielded(), 6000);
        Call memory c = _call(t, D1);
        uint256 bal = NormalZetherToken(t).balanceOf(dAddr);
        uint256 sp = NormalZetherToken(t).balanceOf(MetaTxLib.SHIELD_POOL);
        _expect(t, c, abi.encodeWithSelector(IZetherToken.AmountOutOfRange.selector, uint256(D1), uint256(0)));
        IZetherPool p = IZetherPool(t);
        assertEq(p.poolNonce(dep), 2);
        assertEq(p.poolNextIndex(), 2);
        assertEq(p.poolDepositCount(), 2);
        assertEq(IZetherToken(t).totalShielded(), 6000);
        assertEq(NormalZetherToken(t).balanceOf(dAddr), bal);
        assertEq(NormalZetherToken(t).balanceOf(MetaTxLib.SHIELD_POOL), sp);
        assertEq(sp, 6000 * SCALE);
    }

    // ------------------------------------------------------------------ the depositors (CTR-ZTH-0051)

    /// An `msig` depositor (a derived UA): its UA-ledger balance pays; the registry is asked for it under
    /// `PURPOSE_ZETHER_POOL` over the digest (its msig path is the registry's, not under test here).
    function test_msigDepositor() public {
        address t = _plain();
        bytes32 ms = keccak256("pool msig");
        vm.mockCall(address(reg), abi.encodeCall(IUARegistry.kindOf, (ms)), abi.encode(UAKinds.MSIG));
        NormalZetherToken(t).mintToUA(ms, 10_000 * SCALE, EnvKit.codeUidOf(t));
        Call memory c = _call(t, D1);
        c.depositor = ms;
        c.nonce = 0;
        c.auth.signature = hex"01";
        vm.mockCall(address(reg), abi.encodeWithSelector(IUARegistry.requireAuthorized.selector, ms), "");
        vm.expectCall(
            address(reg),
            abi.encodeCall(
                IUARegistry.requireAuthorized, (ms, ZetherPoolTypes.PURPOSE_ZETHER_POOL, _digest(t, c), c.auth)
            )
        );
        bytes32 label = _send(t, c);
        assertEq(IZetherPool(t).poolDeposit(label).depositor, ms);
        assertEq(NormalZetherToken(t).balanceOfUA(ms), 10_000 * SCALE - D1 * SCALE);
    }

    /// The wrapped kind 3: units wrapped from the leg pay the deposit.
    function test_wrappedKind() public {
        address t = _token(3, 1, uint256(1) << 40, 0);
        _units(t, 3, dAddr, 10_000 * SCALE);
        _send(t, _call(t, D1));
        assertEq(NormalZetherToken(t).balanceOf(MetaTxLib.SHIELD_POOL), D1 * SCALE);
    }

    // ------------------------------------------------------------------ kinds 10 / 11 (ZAP-0045)

    function _reg(uint8 k, uint256 extra) internal returns (address t) {
        t = _token(k, 1, uint256(1) << 40, extra);
        _units(t, k, dAddr, 10_000 * SCALE);
    }

    function _one(bytes32 a) internal pure returns (bytes32[] memory l) {
        l = new bytes32[](1);
        l[0] = a;
    }

    /// `PAUSE` after the denominations, before the denomination check (and the hooks).
    function test_reg_pause_inItsPlace() public {
        for (uint8 k = 10; k <= 11; ++k) {
            address t = _reg(k, 0);
            uint64 until = uint64(block.timestamp + 1 days);
            vm.prank(issuer);
            IRegulatedToken(t).pause(REF, until, EnvKit.codeUidOf(t));
            Call memory c = _call(t, 7);
            _expect(t, c, abi.encodeWithSelector(IRegulatedToken.TokenPaused.selector, until));
            c.validUntilBlock = 0;
            _expect(t, c, abi.encodeWithSelector(IZetherPool.Expired.selector, uint256(0)));
        }
    }

    /// `_regSender(depositor)`: `Frozen`, `Denied` (the Zether kinds take no `ALLOWLIST`), after the pool's own checks.
    function test_reg_senderHooks() public {
        for (uint8 k = 10; k <= 11; ++k) {
            address t = _reg(k, 0);
            vm.prank(issuer);
            IRegulatedToken(t).freeze(dep, REF, 0, EnvKit.codeUidOf(t));
            Call memory c = _call(t, D1);
            _expect(t, c, abi.encodeWithSelector(IRegulatedToken.Frozen.selector, dep));
            c.nonce = 3;
            _expect(t, c, abi.encodeWithSelector(IZetherPool.PoolNonce.selector));

            t = _reg(k, 1 << GovernanceBits.DENYLIST);
            vm.prank(issuer);
            IRegulatedToken(t).setDenied(_one(dep), true, EnvKit.codeUidOf(t));
            _expect(t, _call(t, D1), abi.encodeWithSelector(IRegulatedToken.Denied.selector, dep));
        }
    }

    /// `_regReceiver(depositor)`: the registry's `NotEligible` on a depositor the sender hook passes.
    function test_regReceiverOnDepositor() public {
        address[2] memory ts = [_reg(10, 1 << GovernanceBits.KYC), _reg(11, 1 << GovernanceBits.KYC)];
        (bytes32[] memory as_, uint64[] memory fl, uint64[] memory vu) = (_one(dep), new uint64[](1), new uint64[](1));
        (fl[0], vu[0]) = (SANCTIONED, type(uint64).max);
        vm.prank(attester);
        creg.setCompliance(as_, fl, vu, EnvKit.regUidOf(address(creg)));
        for (uint256 i; i < 2; ++i) {
            _expect(
                ts[i], _call(ts[i], D1), abi.encodeWithSelector(IRegulatedToken.NotEligible.selector, dep, uint8(0))
            );
        }
    }

    /// A frozen depositor with a bad signature: the kind's error, never `UAUnauthorized` (admission first).
    function test_admissionBeforeSignature() public {
        for (uint8 k = 10; k <= 11; ++k) {
            address t = _reg(k, 0);
            vm.prank(issuer);
            IRegulatedToken(t).freeze(dep, REF, 0, EnvKit.codeUidOf(t));
            Call memory c = _call(t, D1);
            c.auth.signature[5] ^= 0x01;
            _expect(t, c, abi.encodeWithSelector(IRegulatedToken.Frozen.selector, dep));
        }
    }

    /// An admitted depositor on kinds 10 / 11 deposits.
    function test_reg_accepted() public {
        for (uint8 k = 10; k <= 11; ++k) {
            address t = _reg(k, 0);
            bytes32 label = _send(t, _call(t, D1));
            assertEq(IZetherPool(t).poolDeposit(label).source, 2);
            assertEq(NormalZetherToken(t).balanceOf(MetaTxLib.SHIELD_POOL), D1 * SCALE);
        }
    }
}
