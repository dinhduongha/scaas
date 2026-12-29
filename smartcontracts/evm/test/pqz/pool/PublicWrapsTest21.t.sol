// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {IOpenFactory} from "../../../src/factory/IOpenFactory.sol";
import {OpenFactory} from "../../../src/factory/OpenFactory.sol";
import {IFactoryToken} from "../../../src/factory/IFactoryToken.sol";
import {GovernanceRouter} from "../../../src/governance/GovernanceRouter.sol";
import {MetaTxLib} from "../../../src/common/MetaTxLib.sol";
import {IUARegistry} from "../../../src/ua/IUARegistry.sol";
import {PqzSafety} from "../../../src/pqz/PqzSafety.sol";
import {PqzSet} from "../../../src/pqz/PqzSet.sol";
import {NormalPqzToken} from "../../../src/pqz/NormalPqzToken.sol";
import {ZetherTypes} from "../../../src/zether/ZetherTypes.sol";
import {IPqzPool} from "../../../src/pqz/pool/IPqzPool.sol";
import {PoolUnsupportedSet} from "../../../src/pqz/pool/PqzPoolTypes.sol";
import {PqzRegFixture} from "../../as/confidential/PqzRegFixture.sol";
import {PQZ_UID} from "../helpers/PqzRegistryBase.sol";
import {Catalogue, pqzEnv} from "../../helpers/Catalogue.sol";
import {EnvKit} from "../../helpers/EnvKit.sol";
import {PqzPoolFixture} from "./PqzPoolFixture.sol";
import {PqzPoolPrecompile} from "./PqzPoolPrecompile.sol";
import {PoolSinkKey} from "../../../script/pqz/PoolSinkKey.sol";

/// @notice Public wraps plan, Task B1 (PQZ half): spec §10 test 21 (PWR-0001, PWR-0002; PQP-0001, PQP-0002) on the built
///         kind 4 / 5 / 12 / 13 releases of the PQZ pool (pqz-pool L2 Tasks 3, 6, 7), one test per row, by the spec's
///         number, at the four sets (a row's expectation per set is written in it). Rows the L2 suites hold under other
///         names (`PqzPoolCreate.t.sol`) run here again. Rows that need no gas read op 15 from `PqzMock`; the gas rows
///         run on the pool's priced stand-in (`PqzPoolPrecompile`). One row has no target on these releases: `OFF`
///         accepted and `CUSTOM` refused on a PQZ release that builds no PQZ pool (PQZ L2 Task 6 left none; Part S's
///         record holds its kill, `cfg-custom-accepted-off-*`). Tests only. **UNAUDITED.**
contract PublicWrapsTest21PqzTest is PqzPoolFixture {
    bytes internal constant OP15 = hex"0f00000000";

    function setUp() public {
        _stack();
        _releaseWrapped();
    }

    function _eligible() internal {
        _mockPoolSelftest(PqzSet.POOL_SELFTEST);
    }

    /// 21: `DEFAULT` accepted with the pool off on every ineligible case: op 15 answering another word, `OFFCHAIN`, a set
    /// without a pool (`n2816-kmax65536`). The control: eligible, on (at the three sets with a pool).
    function test21_default_offOnEveryIneligibleCase() public {
        for (uint256 w; w < 2; ++w) {
            _mockPoolSelftest(bytes32(0));
            assertFalse(_create(w == 1, _kindCfg(w == 1, _poolCfg(0))).poolOn(), "op 15 the zero word: off");
            _mockPoolSelftest(bytes32(uint256(PqzSet.POOL_SELFTEST) ^ 1));
            assertFalse(_create(w == 1, _kindCfg(w == 1, _poolCfg(0))).poolOn(), "op 15 another word: off");
            _eligible();
            assertFalse(_create(w == 1, _offCfg(w == 1, _poolCfg(0))).poolOn(), "OFFCHAIN: off");
            assertEq(
                _create(w == 1, _kindCfg(w == 1, _poolCfg(0))).poolOn(), PqzSet.HAS_POOL, "eligible: on iff HAS_POOL"
            );
        }
    }

    /// 21: `OFF` resolves off (M15's third form), on an eligible chain, with no op 15 call.
    function test21_off_resolvesOff_noOp15Call() public {
        vm.expectCall(PqzSafety.PQZ, OP15, 0);
        _eligible();
        for (uint256 w; w < 2; ++w) {
            assertFalse(_create(w == 1, _kindCfg(w == 1, _poolCfg(2))).poolOn(), "OFF: off");
        }
    }

    /// 21: each `CUSTOM` refusal unchanged (PQP-0002's field numbers), then the set's and the chain's refusals, each with
    /// its control.
    function test21_custom_refusalsUnchanged() public {
        _eligible();
        IFactoryToken.PqzPoolConfig memory p = _poolCfg(1);
        p.hashMatrix = 2;
        _refused(false, _kindCfg(false, p), _invalid(2));
        p = _poolCfg(1);
        p.hashKind = 1;
        _refused(false, _kindCfg(false, p), _invalid(3));
        p = _poolCfg(1);
        p.ragequitMode = 2;
        _refused(false, _kindCfg(false, p), _invalid(4));
        p = _poolCfg(1);
        p.associationMode = 3;
        _refused(false, _kindCfg(false, p), _invalid(5));
        p = _poolCfg(1);
        p.aspUA = _stranger();
        _refused(false, _kindCfg(false, p), _invalid(6));
        p = _poolCfg(1);
        p.denominations = new uint64[](9);
        _refused(false, _kindCfg(false, p), _invalid(8));
        if (!PqzSet.HAS_POOL) {
            _refused(false, _kindCfg(false, _poolCfg(1)), abi.encodeWithSelector(PoolUnsupportedSet.selector));
            return;
        }
        _mockPoolSelftest(bytes32(0));
        _refused(
            false, _kindCfg(false, _poolCfg(1)), abi.encodeWithSelector(IPqzPool.PoolUnsupportedOnThisChain.selector)
        );
        _eligible();
        assertTrue(_create(false, _kindCfg(false, _poolCfg(1))).poolOn(), "the control: CUSTOM on");
    }

    /// 21: `DEFAULT` with an auditor: the pool on, `auditorLink` off.
    function test21_default_withAuditor_poolOn_linkOff() public {
        vm.skip(!PqzSet.HAS_POOL);
        _eligible();
        assertTrue(aMode != uint8(ZetherTypes.AuditorMode.NONE), "the fixture's token has an auditor");
        IPqzPool t = _create(false, _kindCfg(false, _poolCfg(0)));
        assertTrue(t.poolOn(), "on");
        assertFalse(t.poolConfig().auditorLink, "link off");
    }

    /// 21: "off" written in the other design's field (`zetherPool.mode = 2` on a PQZ kind): `ConfigFieldForOtherKind(4)`;
    /// the control without it is created.
    function test21_offInOtherDesignsField_refused() public {
        _eligible();
        for (uint256 w; w < 2; ++w) {
            IFactoryToken.TokenConfig memory c = _kindCfg(w == 1, _poolCfg(0));
            c.conf.zetherPool.mode = 2;
            _refused(w == 1, c, abi.encodeWithSelector(IFactoryToken.ConfigFieldForOtherKind.selector, uint8(4)));
            _create(w == 1, _kindCfg(w == 1, _poolCfg(0)));
        }
    }

    /// 21: no op 15 call where `HAS_POOL` is false or the token is `OFFCHAIN`, under `DEFAULT`; `OFFCHAIN` under `CUSTOM`
    /// neither (its pool is on without the probe, at a set with a pool).
    function test21_noOp15Call_noPoolSetOrOffchain() public {
        vm.expectCall(PqzSafety.PQZ, OP15, 0);
        _eligible();
        for (uint256 w; w < 2; ++w) {
            assertFalse(_create(w == 1, _offCfg(w == 1, _poolCfg(0))).poolOn(), "OFFCHAIN DEFAULT: off");
            if (!PqzSet.HAS_POOL) assertFalse(_create(w == 1, _kindCfg(w == 1, _poolCfg(0))).poolOn(), "no pool set");
            else assertTrue(_create(w == 1, _offCfg(w == 1, _poolCfg(1))).poolOn(), "OFFCHAIN CUSTOM: on");
        }
    }

    /// 21: an op 15 call that fails, or answers anything but one word, is `ProbeGasLow` under `CUSTOM` too, never
    /// `PoolUnsupportedOnThisChain` (and under `DEFAULT` never off).
    function test21_failedOp15_ProbeGasLow_bothModes() public {
        vm.skip(!PqzSet.HAS_POOL);
        for (uint8 m; m < 2; ++m) {
            vm.mockCallRevert(PqzSafety.PQZ, OP15, "");
            vm.expectPartialRevert(IOpenFactory.ProbeGasLow.selector);
            factory.createToken(_kindOf(false), 1, abi.encode(_kindCfg(false, _poolCfg(m))), bytes32(++poolSalt));
            vm.mockCall(PqzSafety.PQZ, OP15, new bytes(64));
            vm.expectPartialRevert(IOpenFactory.ProbeGasLow.selector);
            factory.createToken(_kindOf(false), 1, abi.encode(_kindCfg(false, _poolCfg(m))), bytes32(++poolSalt));
            _eligible();
            assertTrue(_create(false, _kindCfg(false, _poolCfg(m))).poolOn(), "the control: one word");
        }
    }
}

/// Kinds 12 and 13: `DEFAULT` off with no op 15 call; `OFF` off (test 21's ineligible rows of the regulated kinds).
/// **UNAUDITED.**
abstract contract PublicWrapsTest21PqzRegCases is PqzRegFixture {
    bytes internal constant OP15 = hex"0f00000000";
    uint256 internal regSalt;

    function setUp() public virtual override {
        poolSink = PoolSinkKey.write(PQZ_UID);
        super.setUp();
    }

    function _new(uint8 mode) internal returns (IPqzPool) {
        IFactoryToken.TokenConfig memory c = _regCfg();
        c.conf.pqzPool.mode = mode;
        c.conf.pqzPool.denominations = new uint64[](0);
        return IPqzPool(factory.createToken(_kind(), 1, abi.encode(c), bytes32(++regSalt)));
    }

    function test21_default_regulated_off_noOp15Call() public {
        vm.expectCall(PqzSafety.PQZ, OP15, 0);
        _mockPoolSelftest(PqzSet.POOL_SELFTEST);
        assertFalse(_new(0).poolOn(), "DEFAULT on kinds 12 / 13: off");
        assertFalse(_new(2).poolOn(), "OFF: off");
    }
}

contract PublicWrapsTest21PqzReg12Test is PublicWrapsTest21PqzRegCases {
    function _isWrapped() internal pure override returns (bool) {
        return false;
    }
}

contract PublicWrapsTest21PqzReg13Test is PublicWrapsTest21PqzRegCases {
    function _isWrapped() internal pure override returns (bool) {
        return true;
    }
}

/// 21, the gas sweep (PQZ half), on the priced stand-in at an op 15 price above 64 × the measured cost of the rest of the
/// creation (128 × the creation at price 1, relayed): `createToken` with `DEFAULT` (and `CUSTOM`) on an eligible chain over every gas limit
/// from too little to ample, directly and through a relayed `GovernanceRouter.mtxCreateToken` (a native signer, fee 0):
/// each limit a revert or a token with `poolOn() = true`, never success with the pool off; a starved probe is
/// `ProbeGasLow`, never `PoolUnsupportedOnThisChain`. M33's positive control is this sweep with the mutant applied: one
/// limit then gives a token with the pool off. **UNAUDITED.**
contract PublicWrapsTest21PqzSweepTest is PqzPoolFixture {
    bytes32 constant CREATE_TOKEN = keccak256(
        "UACreateToken(bytes32 from,address target,uint8 kind,uint64 version,bytes32 initHash,bytes32 salt,uint256 batch,uint256 nonce,uint256 validUntil,uint32 mode,address relayer,uint256 fee,address feeRecipient)"
    );
    PqzPoolPrecompile internal pq;
    GovernanceRouter internal router;
    OpenFactory internal rf;
    address internal signer;
    uint256 internal signerKey;

    function setUp() public {
        noOp15Mock = true;
        _stack();
        address next = EnvKit.nextCreate(2);
        router = new GovernanceRouter(PQZ_UID, address(reg), address(0), false, next);
        rf = EnvKit.factory(registrar, PQZ_UID, 0, address(router));
        Catalogue.release(
            rf,
            IOpenFactory.TokenKind.NORMAL_PQZ,
            1,
            pqzEnv(address(rf), PQZ_UID, address(reg), address(pqv), poolSink),
            type(NormalPqzToken).creationCode
        );
        vm.prank(registrar);
        rf.setTokenKindEnabled(IOpenFactory.TokenKind.NORMAL_PQZ, true, EnvKit.uidOf(address(rf)));
        (signer, signerKey) = makeAddrAndKey("test21 creator");
        pq = _standIn();
    }

    function test21_gasSweep_default_direct() public {
        vm.skip(!PqzSet.HAS_POOL);
        _sweep(0, false);
    }

    function test21_gasSweep_default_relayed() public {
        vm.skip(!PqzSet.HAS_POOL);
        _sweep(0, true);
    }

    function test21_gasSweep_custom_starvedIsProbeGasLow_direct() public {
        vm.skip(!PqzSet.HAS_POOL);
        _sweep(1, false);
    }

    function test21_gasSweep_custom_starvedIsProbeGasLow_relayed() public {
        vm.skip(!PqzSet.HAS_POOL);
        _sweep(1, true);
    }

    /// From half op 15's price (too little) in steps of an eighth of it, to two creations past the first limit that
    /// creates (ample). A starved stand-in burns all it is given, so the steps are coarse; every limit between the
    /// probe's starvation and its price leaves the token more than the rest of the creation (the price is 80 x that).
    function _sweep(uint8 mode, bool relayed) internal {
        bytes memory args = abi.encode(_kindCfg(false, _poolCfg(mode)));
        // M33's positive control needs op 15's price above 64 x what follows the probe: the whole relayed creation at
        // price 1 bounds that from above
        pq.setPoolSelftest(PqzSet.POOL_SELFTEST, 1);
        uint256 price = 80 * _fullCost(args, true);
        pq.setPoolSelftest(PqzSet.POOL_SELFTEST, price);
        uint256 full = _fullCost(args, relayed);
        (uint256 on, uint256 starved) = (0, 0);
        for (uint256 g = price / 2; on < 2 && g <= 2 * full; g += price / 8) {
            (bool ok, bytes memory ret) = _try(args, relayed, g);
            if (ok) {
                assertTrue(IPqzPool(abi.decode(ret, (address))).poolOn(), "created with the pool off");
                ++on;
            } else {
                assertTrue(
                    ret.length < 4 || bytes4(ret) != IPqzPool.PoolUnsupportedOnThisChain.selector,
                    "a starved probe read as unsupported"
                );
                if (ret.length >= 4 && bytes4(ret) == IOpenFactory.ProbeGasLow.selector) ++starved;
            }
        }
        assertGt(on, 0, "the sweep reaches a creation");
        assertGt(starved, 0, "the sweep starves the probe");
    }

    function _fullCost(bytes memory args, bool relayed) internal returns (uint256 used) {
        uint256 snap = vm.snapshotState();
        uint256 g = gasleft();
        (bool ok,) = _try(args, relayed, 1 << 30);
        used = g - gasleft();
        assertTrue(ok, "the control: the creation with ample gas");
        vm.revertToState(snap);
    }

    function _try(bytes memory args, bool relayed, uint256 g) internal returns (bool ok, bytes memory ret) {
        bytes32 salt = bytes32(++poolSalt);
        if (!relayed) {
            (ok, ret) = address(rf).call{gas: g}(
                abi.encodeCall(IOpenFactory.createToken, (IOpenFactory.TokenKind.NORMAL_PQZ, 1, args, salt))
            );
            return (ok, ret);
        }
        bytes32 from = bytes32(uint256(uint160(signer)));
        MetaTxLib.UAEnvelope memory e = MetaTxLib.UAEnvelope(
            from, 0, router.mtxNonce(from, 0), block.timestamp + 1 hours, 0, address(0), 0, address(0)
        );
        IUARegistry.UASig memory a;
        a.signature = _sign(e, args, salt);
        (ok, ret) = address(router).call{gas: g}(
            abi.encodeCall(
                GovernanceRouter.mtxCreateToken, (e, address(rf), IOpenFactory.TokenKind.NORMAL_PQZ, 1, args, salt, a)
            )
        );
        if (ok) ret = abi.encode(rf.predictAddress(from, 1, uint16(IOpenFactory.TokenKind.NORMAL_PQZ), salt));
    }

    function _sign(MetaTxLib.UAEnvelope memory e, bytes memory args, bytes32 salt)
        internal
        view
        returns (bytes memory)
    {
        bytes32 h = keccak256(
            bytes.concat(
                abi.encode(CREATE_TOKEN, e.from, address(rf)),
                abi.encode(uint8(IOpenFactory.TokenKind.NORMAL_PQZ), uint64(1), keccak256(args), salt),
                abi.encode(e.batch, e.nonce, e.validUntil, e.mode, address(0), e.fee, address(0))
            )
        );
        (, string memory name, string memory version, uint256 chainId, address verifying, bytes32 dsalt,) =
            router.eip712Domain();
        bytes32 domain = keccak256(
            abi.encode(
                keccak256(
                    "EIP712Domain(string name,string version,uint256 chainId,address verifyingContract,bytes32 salt)"
                ),
                keccak256(bytes(name)),
                keccak256(bytes(version)),
                chainId,
                verifying,
                dsalt
            )
        );
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(signerKey, keccak256(abi.encodePacked("\x19\x01", domain, h)));
        return abi.encodePacked(r, s, v);
    }
}
