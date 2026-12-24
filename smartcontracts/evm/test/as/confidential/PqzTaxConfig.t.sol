// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {MessageHashUtils} from "@openzeppelin/contracts/utils/cryptography/MessageHashUtils.sol";
import {PqzRegFixture} from "./PqzRegFixture.sol";
import {ConfTaxSuite} from "./ConfTaxSuite.sol";
import {NormalPqzToken} from "../../../src/pqz/NormalPqzToken.sol";
import {WrappedPqzToken} from "../../../src/pqz/WrappedPqzToken.sol";
import {GovernanceBits} from "../../../src/governance/GovernanceBits.sol";
import {IGovernance} from "../../../src/governance/IGovernance.sol";
import {GovernanceRouter} from "../../../src/governance/GovernanceRouter.sol";
import {GovernanceRouterTypes as T} from "../../../src/governance/GovernanceRouterBase.sol";
import {IAdmin} from "../../../src/governance/IAdmin.sol";
import {MetaTxLib} from "../../../src/common/MetaTxLib.sol";
import {POOL_SINK} from "../../../src/pqz/pool/PqzPoolTypes.sol";
import {IFactoryToken} from "../../../src/factory/IFactoryToken.sol";
import {IOpenFactory} from "../../../src/factory/IOpenFactory.sol";
import {OpenFactory} from "../../../src/factory/OpenFactory.sol";
import {IUARegistry} from "../../../src/ua/IUARegistry.sol";
import {UAKinds} from "../../../src/ua/UAKinds.sol";
import {EnvKit} from "../../helpers/EnvKit.sol";
import {MockWallet} from "../../ua/UARegistryBase.sol";
import {IMetaTx} from "../../../src/metatx/IMetaTx.sol";
import {SALTED_DOMAIN} from "../../metatx/NamedEntry.t.sol";
import {PQZ_UID} from "../../pqz/helpers/PqzRegistryBase.sol";
import {regArgs} from "../../helpers/Catalogue.sol";
import {IKindMasks, kindMasks} from "../../helpers/KindMasks.sol";
import {nid} from "../../helpers/Ids.sol";

/// The configuration of the taxed confidential payment on kinds 12 and 13: the shared suite, and the router's six ops
/// (CTR-GOV-0035, CTR-GOV-0036). The PQZ precompile is mocked. UNAUDITED.
abstract contract PqzTaxConfigBase is PqzRegFixture, ConfTaxSuite {
    function setUp() public virtual override {
        super.setUp();
        _s.factory = factory;
        (_s.kind, _s.baseKind) = (_kind(), IOpenFactory.TokenKind.NORMAL_PQZ);
        (_s.registry, _s.admin, _s.issuer) = (address(reg), ownerA, issuer);
        _s.p = [alice, bob, carol, more[2], more[3], more[4]];
        _use(_taxCfg(), "conf-tax");
        _s.maxShielded = uint64(tok.maxShielded());
    }

    function _plainCfg() internal view override returns (IFactoryToken.TokenConfig memory) {
        return _regCfg();
    }

    function _baseCfg() internal view override returns (IFactoryToken.TokenConfig memory) {
        return _cfg(uint256(1) << 40);
    }

    function _use(IFactoryToken.TokenConfig memory c, bytes32 salt) internal override {
        tok = NormalPqzToken(factory.createToken(_kind(), 1, abi.encode(c), salt));
        w = WrappedPqzToken(payable(address(tok)));
        _s.token = address(tok);
    }

    function _doFreeze(bytes32 a) internal override {
        _freeze(a);
    }

    function _doDeny(bytes32 a) internal override {
        _attestDenied(a);
    }

    function _denyList() internal view override returns (address, uint64) {
        return (address(creg), SANCTIONED);
    }

    function _badAccounts() internal view override returns (bytes32[] memory bad) {
        bad = new bytes32[](6);
        bad[0] = nid(address(0xE0A)); // no PQZ key
        bad[1] = aud;
        bad[2] = nid(address(tok));
        bad[3] = nid(MetaTxLib.UA_POOL);
        bad[4] = nid(MetaTxLib.SHIELD_POOL);
        bad[5] = POOL_SINK;
    }

    // ------------------------------------------------------------------ the router's six ops (Task C7)

    uint256 internal constant RKEY = 0xC7;
    uint256 internal constant ROUTER_LANE = 7;
    GovernanceRouter internal router;

    struct Twin {
        bytes4 sel;
        bytes32 typehash;
        bytes args;
        uint8 bit;
    }

    /// The factory's tokens name a real router (made first, at the factory's address-to-be).
    function _newFactory() internal override returns (OpenFactory) {
        router = new GovernanceRouter(PQZ_UID, address(reg), address(0), false, EnvKit.nextCreate(2));
        return EnvKit.factory(registrar, PQZ_UID, notice, address(router));
    }

    /// The six ops in an order in which each one is valid.
    function _twins() internal view returns (Twin[6] memory t) {
        t[0] = Twin(router.mtxSetConfTaxAccount.selector, T.UA_SET_CONF_TAX_ACCOUNT, abi.encode(carol), TAX);
        t[1] = Twin(
            router.mtxSetConfTaxClass.selector,
            T.UA_SET_CONF_TAX_CLASS,
            abi.encode(uint8(1), uint8(2), uint32(50_000), uint32(100_000), true, uint64(0)),
            TAX
        );
        t[2] = Twin(router.mtxSetConfMinAmt.selector, T.UA_SET_CONF_MIN_AMT, abi.encode(uint64(9)), TAX);
        t[3] = Twin(
            router.mtxSetConfFeeFloors.selector, T.UA_SET_CONF_FEE_FLOORS, abi.encode(uint32(7), uint64(0)), FEE_MIN
        );
        t[4] = Twin(router.mtxSetTaxAccountOf.selector, T.UA_SET_TAX_ACCOUNT_OF, abi.encode(alice, more[2]), ACCOUNT);
        t[5] = Twin(router.mtxRetireConfTaxClass.selector, T.UA_RETIRE_CONF_TAX_CLASS, abi.encode(uint8(1)), TAX);
    }

    /// An ERC-1271 wallet that signs the router's ops with `RKEY`, a holder of bits 23, 33 and 34 when `holds`.
    function _signer(bool holds) internal returns (bytes32 s) {
        s = nid(address(new MockWallet(vm.addr(RKEY), 0, 0, address(reg))));
        for (uint8 i; holds && i < 3; ++i) {
            _grantTo([TAX, FEE_MIN, ACCOUNT][i], s);
        }
    }

    /// Op `t` for the token, signed by `from` over `signed` and sent with `sent`, at fee 0 with a relayer and a fee recipient
    /// the struct does not bind (zero in the digest).
    function _twin(Twin memory t, bytes32 from, bytes32 signed, bytes32 sent) internal view returns (bytes memory) {
        MetaTxLib.UAEnvelope memory e = MetaTxLib.UAEnvelope(
            from,
            ROUTER_LANE,
            router.mtxNonce(from, ROUTER_LANE),
            block.timestamp + 300,
            0,
            address(0xBEEF),
            0,
            address(0xFEE)
        );
        bytes32 h = keccak256(
            bytes.concat(
                abi.encode(t.typehash, from, address(tok)),
                t.args,
                abi.encode(signed, e.batch, e.nonce, e.validUntil, e.mode, address(0), e.fee, address(0))
            )
        );
        bytes memory head = bytes.concat(abi.encode(e, address(tok)), t.args, abi.encode(sent));
        return bytes.concat(t.sel, head, abi.encode(head.length + 32), _auth(h));
    }

    /// The `UASig` of `RKEY` over struct hash `h` in the router's domain, as the tail of a call.
    function _auth(bytes32 h) internal view returns (bytes memory tail) {
        IUARegistry.UASig memory auth;
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(RKEY, MessageHashUtils.toTypedDataHash(_routerDomain(), h));
        auth.signature = abi.encodePacked(r, s, v);
        tail = abi.encode(auth); // its first word is the offset of the one argument
        assembly ("memory-safe") {
            let n := sub(mload(tail), 32)
            tail := add(tail, 32)
            mstore(tail, n)
        }
    }

    function _routerDomain() internal view returns (bytes32) {
        (, string memory name, string memory version, uint256 chainId, address vc, bytes32 salt,) =
            router.eip712Domain();
        return
            keccak256(abi.encode(SALTED_DOMAIN, keccak256(bytes(name)), keccak256(bytes(version)), chainId, vc, salt));
    }

    function _relay(bytes memory cd) internal returns (bool ok, bytes memory ret) {
        vm.prank(address(0x4E1A));
        (ok, ret) = address(router).call(cd);
    }

    function test_router_sixOps_relayedAtFeeZero() public {
        _notice(0);
        bytes32 s = _signer(true);
        Twin[6] memory t = _twins();
        for (uint256 i; i < 6; ++i) {
            (bool ok, bytes memory ret) = _relay(_twin(t[i], s, _word(), _word()));
            assertTrue(ok, string.concat(vm.toString(i), " ", vm.toString(ret)));
            assertEq(router.mtxNonce(s, ROUTER_LANE), i + 1);
        }
        assertEq(_t().confTaxAccount(), carol);
        _is(_t().confTaxClass(1).terms, _terms(2, 50_000, 0, 100_000, 0), "the class");
        assertEq(_t().confTaxClass(1).retiresAt, block.timestamp, "retired");
        _minIs(9, 0, 0);
        _floorsAre(7, 0, 0, 0, 0);
        assertEq(_t().taxAccountOf(alice), more[2]);
        assertEq(_t().taxAccountOf(bob), carol);
    }

    /// The words the six ops leave at their defaults: a class with a fixed floor and no maximum, a fixed fee floor.
    function test_router_fixedFloors_relayed() public {
        _notice(0);
        bytes32 s = _signer(true);
        Twin[6] memory t = _twins();
        t[1].args = abi.encode(uint8(1), uint8(3), uint32(0), uint32(0), false, uint64(5));
        t[3].args = abi.encode(uint32(0), uint64(6));
        for (uint256 i; i < 4; ++i) {
            (bool ok, bytes memory ret) = _relay(_twin(t[i], s, _word(), _word()));
            assertTrue(ok, string.concat(vm.toString(i), " ", vm.toString(ret)));
        }
        _is(_t().confTaxClass(1).terms, _terms(3, 0, 5, 1_000_000, type(uint64).max), "the class");
        _floorsAre(0, 6, 0, 0, 0);
    }

    /// Each op signed and sent for another chain's word is refused by the token by name; signed for the own word and sent
    /// with another it is a bad signature; the signer without the bit is `MissingRole` with its own id. No nonce is spent.
    function test_router_sixOps_refusals() public {
        bytes32 s = _signer(true);
        bytes32 no = _signer(false);
        bytes32 own = _word();
        bytes32 sib = keccak256("a sibling with the same chain id");
        Twin[6] memory t = _twins();
        for (uint256 i; i < 6; ++i) {
            string memory n = vm.toString(i);
            (bool ok, bytes memory ret) = _relay(_twin(t[i], s, sib, sib));
            assertFalse(ok, n);
            assertEq(ret, abi.encodeWithSelector(IAdmin.ChainUidMismatch.selector, own, sib), n);
            (ok, ret) = _relay(_twin(t[i], s, own, sib));
            assertFalse(ok, n);
            assertEq(bytes4(ret), IMetaTx.MetaTxBadSignature.selector, n);
            (ok, ret) = _relay(_twin(t[i], no, own, own));
            assertFalse(ok, n);
            assertEq(ret, abi.encodeWithSelector(IGovernance.MissingRole.selector, t[i].bit, no), n);
        }
        assertEq(router.mtxNonce(s, ROUTER_LANE), 0);
        assertEq(router.mtxNonce(no, ROUTER_LANE), 0);
        assertEq(_t().confTaxAccount(), 0, "nothing written");
    }
}

contract PqzTaxConfig12Test is PqzTaxConfigBase {
    function _isWrapped() internal pure override returns (bool) {
        return false;
    }
}

contract PqzTaxConfig13Test is PqzTaxConfigBase {
    function _isWrapped() internal pure override returns (bool) {
        return true;
    }
}

/// The governance masks of every token kind, one row each, written as literal bits (one byte per bit): what bits 33 and 34
/// add to kinds 10 to 13 and to no other kind.
contract ConfTaxMasksTest is Test {
    bytes internal constant NORMAL = hex"000102111e";
    bytes internal constant NORMAL_R = hex"011e";
    bytes internal constant WRAPPED = hex"0001030411191a1b1f";
    bytes internal constant WRAPPED_R = hex"0103041a1b";
    bytes internal constant REG_C = hex"050607090a1516171c"; // 5-7, 9, 10, 21, 22, 23, 28: a confidential kind's; + 8 on 8, 9
    bytes internal constant REG_CR = hex"050607090a151617";
    bytes internal constant CONTRACT_ONLY = hex"06070a15"; // without bit 5 (CTR-GOV-0038)
    address internal constant REGISTRY = address(0x4E6);

    function _b(bytes memory list) internal pure returns (uint256 m) {
        for (uint256 i; i < list.length; ++i) {
            m |= uint256(1) << uint8(list[i]);
        }
    }

    /// `[valid, role, contract-only]` of kind `k` as pinned.
    function _row(uint8 k) internal pure returns (uint256 v, uint256 r, uint256 c) {
        bool wrapped = k % 2 == 1;
        (v, r) = wrapped ? (_b(WRAPPED), _b(WRAPPED_R)) : (_b(NORMAL), _b(NORMAL_R));
        if (wrapped) c = _b(hex"03");
        if (k >= 8) (v, r, c) = (v | _b(REG_C), r | _b(REG_CR), c | _b(CONTRACT_ONLY));
        if (k == 8 || k == 9) (v, r) = (v | 1 << 8, r | 1 << 8);
        if (k == 4 || k == 5 || k == 12 || k == 13) (v, r) = (v | _b(hex"18"), r | _b(hex"18"));
        if ((k >= 2 && k <= 5) || k >= 10) (v, r) = (v | _b(hex"20"), r | _b(hex"20"));
        if (k >= 10) (v, r, c) = (v | _b(hex"2122"), r | _b(hex"2122"), c | _b(hex"22"));
    }

    function _kind(uint8 k) internal {
        IKindMasks t = kindMasks(k, address(this), regArgs());
        (uint256 v, uint256 r, uint256 c) = _row(k);
        uint256[6] memory m = t.masks();
        string memory n = vm.toString(k);
        assertEq(m[0], v, string.concat("valid ", n));
        assertEq(m[1], r, string.concat("roles ", n));
        assertEq(m[2], c, string.concat("contract-only ", n));
        uint256 both = _b(hex"2122");
        assertEq((m[3] | m[4] | m[5] | GovernanceBits.ISSUER_BITS) & both, 0, "33, 34: no scalar, scope, delay, seat");
        // the grant check, with the kind's own masks: bits 33 and 34 are roles of kinds 10 to 13 alone; an `msig` UA holds
        // each contract-only regulated bit of kinds 8 to 13 as built
        bytes32 ms = keccak256("ms");
        vm.mockCall(REGISTRY, abi.encodeCall(IUARegistry.kindOf, (ms)), abi.encode(UAKinds.MSIG));
        for (uint8 b = 33; b <= 34; ++b) {
            if (k < 10) vm.expectRevert(abi.encodeWithSelector(IGovernance.NoSuchRole.selector, b));
            t.grant(b, ms, REGISTRY);
        }
        if (k < 8) return;
        uint8[5] memory five = [5, 6, 7, 10, 21];
        for (uint256 i; i < 5; ++i) {
            t.grant(five[i], keccak256(abi.encode("ms", five[i])), _msigAt(keccak256(abi.encode("ms", five[i]))));
        }
        if (k % 2 == 0) return;
        vm.expectRevert(abi.encodeWithSelector(IGovernance.RoleNotContract.selector, uint8(3), ms));
        t.grant(3, ms, REGISTRY); // bit 3 stays a native contract's
    }

    function _msigAt(bytes32 ms) internal returns (address) {
        vm.mockCall(REGISTRY, abi.encodeCall(IUARegistry.kindOf, (ms)), abi.encode(UAKinds.MSIG));
        return REGISTRY;
    }

    function test_masks_unchanged_otherKinds() public {
        for (uint8 k; k < 10; ++k) {
            if (k != 6 && k != 7) _kind(k);
        }
    }

    function test_masks_kinds10_11() public {
        _kind(10);
        _kind(11);
    }

    function test_masks_kinds12_13() public {
        _kind(12);
        _kind(13);
    }

    /// Bit 21 `MODERATE` is what it was: valid, a role, contract-only and scalar on kinds 8 to 13, no scope, not delay-relaxed.
    function test_bit21_unchanged() public {
        uint256 b = 1 << 21;
        for (uint8 k = 8; k < 14; ++k) {
            uint256[6] memory m = kindMasks(k, address(this), regArgs()).masks();
            assertEq(m[0] & m[1] & m[2] & m[3] & b, b, vm.toString(k));
            assertEq((m[4] | m[5]) & b, 0, vm.toString(k));
        }
        assertEq(GovernanceBits.REGULATED_ROLES, _b(CONTRACT_ONLY) | (1 << 5), "the shared constant");
    }
}
