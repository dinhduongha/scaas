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

/// PQP-0001, PQP-0002 on kinds 4 and 5 (pqz-pool L2 Task 6): the creation vectors, one test each, both kinds in each. The
/// precompile is mocked (`PqzMock`): op 6 its frozen hash, op 15 the zero word unless a test answers `POOL_SELFTEST`. A
/// test that needs the pool (or a set without one) is skipped at the other kind of set; the field checks run at every
/// set (they come before the set). **UNAUDITED.**
contract PqzPoolCreateTest is PqzPoolFixture {
    bytes internal constant OP15 = hex"0f00000000";

    function setUp() public {
        _stack();
        _releaseWrapped();
    }

    function _eligible() internal {
        _mockPoolSelftest(PqzSet.POOL_SELFTEST);
    }

    // ------------------------------------------------------------------ DEFAULT

    function test_default_eligible_poolOn() public {
        vm.skip(!PqzSet.HAS_POOL);
        _eligible();
        for (uint256 w; w < 2; ++w) {
            IPqzPool t = _create(w == 1, _kindCfg(w == 1, _poolCfg(0)));
            assertTrue(t.poolOn(), "DEFAULT, eligible: on");
            _sameConfig(t, _poolCfg(0)); // the all-zero fields: the defaults
        }
    }

    /// An auditor on the token does not change the resolution: on, with the auditor link off (PQP-0036's default).
    function test_default_withAuditor_poolOn_linkOff() public {
        vm.skip(!PqzSet.HAS_POOL);
        _eligible();
        assertTrue(aMode != uint8(ZetherTypes.AuditorMode.NONE), "the fixture's token has an auditor");
        IPqzPool t = _create(false, _kindCfg(false, _poolCfg(0)));
        assertTrue(t.poolOn());
        assertFalse(t.poolConfig().auditorLink);
    }

    /// Op 6 passes and op 15 answers `…00` (a schedule without the pool rows): accepted, off. Another word likewise.
    function test_default_op15OtherWord_poolOff() public {
        vm.skip(!PqzSet.HAS_POOL);
        bytes32[2] memory words = [bytes32(0), bytes32(uint256(PqzSet.POOL_SELFTEST) ^ 1)];
        for (uint256 i; i < 2; ++i) {
            _mockPoolSelftest(words[i]);
            for (uint256 w; w < 2; ++w) {
                IPqzPool t = _create(w == 1, _kindCfg(w == 1, _poolCfg(0)));
                assertFalse(t.poolOn(), "DEFAULT, op 15 another word: off");
            }
        }
        _eligible();
        assertTrue(_create(false, _kindCfg(false, _poolCfg(0))).poolOn(), "the control");
    }

    function test_default_offchain_poolOff() public {
        _eligible();
        for (uint256 w; w < 2; ++w) {
            assertFalse(_create(w == 1, _offCfg(w == 1, _poolCfg(0))).poolOn(), "DEFAULT, OFFCHAIN: off");
        }
    }

    function test_default_offchain_makesNoOp15Call() public {
        vm.expectCall(PqzSafety.PQZ, OP15, 0);
        _eligible();
        for (uint256 w; w < 2; ++w) {
            _create(w == 1, _offCfg(w == 1, _poolCfg(0)));
        }
    }

    /// A set without a pool (`HAS_POOL` false, `n2816-kmax65536`): accepted, off, no op 15 call.
    function test_default_noPoolSet_poolOff() public {
        vm.skip(PqzSet.HAS_POOL);
        _eligible();
        for (uint256 w; w < 2; ++w) {
            assertFalse(_create(w == 1, _kindCfg(w == 1, _poolCfg(0))).poolOn(), "DEFAULT, no pool set: off");
        }
    }

    function test_default_noPoolSet_makesNoOp15Call() public {
        vm.skip(PqzSet.HAS_POOL);
        vm.expectCall(PqzSafety.PQZ, OP15, 0);
        _eligible();
        for (uint256 w; w < 2; ++w) {
            _create(w == 1, _kindCfg(w == 1, _poolCfg(0)));
        }
    }

    /// A `PRECOMPILE` token on a chain without the precompile: the token's own refusal, whatever the pool field says.
    function test_default_noPrecompile_selfTestFailed() public {
        vm.mockCall(PqzSafety.PQZ, hex"0600000000", abi.encode(bytes32(0)));
        _eligible();
        for (uint256 w; w < 2; ++w) {
            _refused(
                w == 1,
                _kindCfg(w == 1, _poolCfg(0)),
                abi.encodeWithSelector(PqzSafety.SelfTestFailed.selector, PqzSafety.PQZ)
            );
        }
    }

    /// A failed op 15 call or an answer of another length than one word: `ProbeGasLow`, never off, in both modes.
    function test_probe_returnsNoWord_reverts() public {
        vm.skip(!PqzSet.HAS_POOL);
        bytes[3] memory answers = [bytes(""), new bytes(31), new bytes(64)];
        for (uint8 m; m < 2; ++m) {
            for (uint256 i; i < 3; ++i) {
                vm.mockCall(PqzSafety.PQZ, OP15, answers[i]);
                vm.expectPartialRevert(IOpenFactory.ProbeGasLow.selector);
                factory.createToken(_kindOf(false), 1, abi.encode(_kindCfg(false, _poolCfg(m))), bytes32(++poolSalt));
            }
            vm.mockCallRevert(PqzSafety.PQZ, OP15, "");
            vm.expectPartialRevert(IOpenFactory.ProbeGasLow.selector);
            factory.createToken(_kindOf(false), 1, abi.encode(_kindCfg(false, _poolCfg(m))), bytes32(++poolSalt));
            _eligible(); // the control: the same creation with one word
            assertTrue(_create(false, _kindCfg(false, _poolCfg(m))).poolOn());
        }
    }

    // ------------------------------------------------------------------ OFF

    function test_off_poolOff_noOp15Call() public {
        vm.expectCall(PqzSafety.PQZ, OP15, 0);
        _eligible();
        for (uint256 w; w < 2; ++w) {
            IPqzPool t = _create(w == 1, _kindCfg(w == 1, _poolCfg(2)));
            assertFalse(t.poolOn(), "OFF: off");
            _sameConfig(t, _poolCfg(2));
        }
    }

    // ------------------------------------------------------------------ CUSTOM

    function test_custom_eligible_poolOn_configStored() public {
        vm.skip(!PqzSet.HAS_POOL);
        _eligible();
        IFactoryToken.PqzPoolConfig memory p = _poolCfg(1);
        (p.hashMatrix, p.ragequitMode, p.associationMode) = (1, 1, 2);
        (p.aspUA, p.auditorLink, p.maxFee) = (alice, true, 7);
        p.denominations = new uint64[](8);
        for (uint256 i; i < 8; ++i) {
            p.denominations[i] = uint64(i + 1);
        }
        p.denominations[7] = uint64(1 << 40); // = maxShielded
        for (uint256 w; w < 2; ++w) {
            IPqzPool t = _create(w == 1, _kindCfg(w == 1, p));
            assertTrue(t.poolOn(), "CUSTOM: on");
            _sameConfig(t, p);
        }
    }

    function test_custom_hashMatrix2_field2() public {
        _customRefused(_with(2, 2), 2);
    }

    function test_custom_hashKind1_field3() public {
        _customRefused(_with(3, 1), 3);
    }

    function test_custom_ragequit2_field4() public {
        _customRefused(_with(4, 2), 4);
    }

    function test_custom_association3_field5() public {
        _customRefused(_with(5, 3), 5);
    }

    /// `CHAIN_DERIVED` on kinds 4 / 5 (no freeze to admit or exclude by), with `RAGEQUIT` so field 4 does not decide.
    function test_custom_chainDerived_onKind4or5_field5() public {
        IFactoryToken.PqzPoolConfig memory p = _with(5, 1);
        p.ragequitMode = 1;
        _customRefused(p, 5);
    }

    function test_custom_aspWithoutNamedAsp_field6() public {
        IFactoryToken.PqzPoolConfig memory p = _poolCfg(1);
        p.aspUA = alice;
        _customRefused(p, 6);
    }

    function test_custom_namedAspZero_field6() public {
        _customRefused(_with(5, 2), 6);
    }

    function test_custom_namedAspNotHolder_field6() public {
        IFactoryToken.PqzPoolConfig memory p = _with(5, 2);
        p.aspUA = _stranger();
        _customRefused(p, 6);
        p.aspUA = alice; // the control: a registered holder
        _customAccepted(p);
    }

    function test_custom_auditorLinkWithoutAuditor_field7() public {
        IFactoryToken.PqzPoolConfig memory p = _poolCfg(1);
        p.auditorLink = true;
        aMode = uint8(ZetherTypes.AuditorMode.NONE);
        for (uint256 w; w < 2; ++w) {
            _refused(w == 1, _kindCfg(w == 1, p), _invalid(7));
        }
        aMode = uint8(ZetherTypes.AuditorMode.OPTIONAL); // the control
        _customAccepted(p);
    }

    function test_custom_denominationsTooMany_field8() public {
        IFactoryToken.PqzPoolConfig memory p = _poolCfg(1);
        p.denominations = new uint64[](9);
        for (uint256 i; i < 9; ++i) {
            p.denominations[i] = uint64(i + 1);
        }
        _customRefused(p, 8);
    }

    function test_custom_denominationsNotIncreasing_field8() public {
        IFactoryToken.PqzPoolConfig memory p = _poolCfg(1);
        p.denominations = new uint64[](2);
        (p.denominations[0], p.denominations[1]) = (5, 5);
        _customRefused(p, 8);
        (p.denominations[0], p.denominations[1]) = (5, 4);
        _customRefused(p, 8);
        (p.denominations[0], p.denominations[1]) = (4, 5); // the control
        _customAccepted(p);
    }

    function test_custom_denominationZero_field8() public {
        IFactoryToken.PqzPoolConfig memory p = _poolCfg(1);
        p.denominations = new uint64[](1);
        _customRefused(p, 8);
    }

    function test_custom_denominationAboveMaxShielded_field8() public {
        IFactoryToken.PqzPoolConfig memory p = _poolCfg(1);
        p.denominations = new uint64[](1);
        p.denominations[0] = uint64(1 << 40) + 1;
        _customRefused(p, 8);
        p.denominations[0] = uint64(1 << 40); // the control
        _customAccepted(p);
    }

    /// `maxFee = 0` is the kinds 12 / 13 refusal only: on kinds 4 / 5 it is accepted.
    function test_custom_maxFeeZero_kind4or5_accepted() public {
        _customAccepted(_poolCfg(1));
    }

    /// `CUSTOM` at `n2816-kmax65536`: every field valid, the set refuses.
    function test_custom_noPoolSet_unsupportedSet() public {
        vm.skip(PqzSet.HAS_POOL);
        _eligible();
        for (uint256 w; w < 2; ++w) {
            _refused(w == 1, _kindCfg(w == 1, _poolCfg(1)), abi.encodeWithSelector(PoolUnsupportedSet.selector));
        }
    }

    function test_custom_op15OtherWord_unsupportedOnThisChain() public {
        vm.skip(!PqzSet.HAS_POOL);
        for (uint256 w; w < 2; ++w) {
            _refused(
                w == 1,
                _kindCfg(w == 1, _poolCfg(1)),
                abi.encodeWithSelector(IPqzPool.PoolUnsupportedOnThisChain.selector)
            );
        }
        _eligible();
        assertTrue(_create(false, _kindCfg(false, _poolCfg(1))).poolOn(), "the control");
    }

    /// An `OFFCHAIN` token takes the pool under `CUSTOM` (PQP-0060), with no op 15 call (the zero word is mocked: a probe
    /// would refuse it).
    function test_custom_offchain_poolOn_noOp15Call() public {
        vm.skip(!PqzSet.HAS_POOL);
        vm.expectCall(PqzSafety.PQZ, OP15, 0);
        for (uint256 w; w < 2; ++w) {
            assertTrue(_create(w == 1, _offCfg(w == 1, _poolCfg(1))).poolOn(), "CUSTOM, OFFCHAIN: on");
        }
    }

    // ------------------------------------------------------------------ helpers

    /// `CUSTOM` with field `f` (2 `hashMatrix`, 3 `hashKind`, 4 `ragequitMode`, 5 `associationMode`) at `v`.
    function _with(uint8 f, uint8 v) internal pure returns (IFactoryToken.PqzPoolConfig memory p) {
        p = _poolCfg(1);
        if (f == 2) p.hashMatrix = v;
        if (f == 3) p.hashKind = v;
        if (f == 4) p.ragequitMode = v;
        if (f == 5) p.associationMode = v;
    }

    /// Refused at `field` on both kinds, at every set (the field checks come before the set's and the chain's).
    function _customRefused(IFactoryToken.PqzPoolConfig memory p, uint8 field) internal {
        _eligible();
        for (uint256 w; w < 2; ++w) {
            _refused(w == 1, _kindCfg(w == 1, p), _invalid(field));
        }
    }

    /// Accepted on both kinds where the set has a pool (on); `PoolUnsupportedSet` where it has none (the fields passed).
    function _customAccepted(IFactoryToken.PqzPoolConfig memory p) internal {
        _eligible();
        for (uint256 w; w < 2; ++w) {
            if (PqzSet.HAS_POOL) {
                assertTrue(_create(w == 1, _kindCfg(w == 1, p)).poolOn(), "CUSTOM: on");
            } else {
                _refused(w == 1, _kindCfg(w == 1, p), abi.encodeWithSelector(PoolUnsupportedSet.selector));
            }
        }
    }
}

/// Kinds 12 and 13 (PQP-0002): `DEFAULT` accepted, off, with no op 15 call; `OFF` off; `CUSTOM` `maxFee = 0` refused (field
/// 9); `CHAIN_DERIVED` taken (with `RAGEQUIT`), and with `LINEAGE` refused at field 4. **UNAUDITED.**
abstract contract PqzPoolCreateRegCases is PqzRegFixture {
    bytes internal constant OP15 = hex"0f00000000";
    uint256 internal regSalt;

    /// the releases name the sink key of `PQZ_UID` (Task 7), stored before them
    function setUp() public virtual override {
        poolSink = PoolSinkKey.write(PQZ_UID);
        super.setUp();
    }

    function _new(IFactoryToken.PqzPoolConfig memory p) internal returns (IPqzPool) {
        IFactoryToken.TokenConfig memory c = _regCfg();
        c.conf.pqzPool = p;
        return IPqzPool(factory.createToken(_kind(), 1, abi.encode(c), bytes32(++regSalt)));
    }

    function _refusedReg(IFactoryToken.PqzPoolConfig memory p, bytes memory err) internal {
        IFactoryToken.TokenConfig memory c = _regCfg();
        c.conf.pqzPool = p;
        vm.expectRevert(err);
        factory.createToken(_kind(), 1, abi.encode(c), bytes32(++regSalt));
    }

    function _pc(uint8 mode) internal pure returns (IFactoryToken.PqzPoolConfig memory p) {
        p.mode = mode;
        p.denominations = new uint64[](0);
    }

    function test_default_regulated_poolOff_noOp15Call() public {
        vm.expectCall(PqzSafety.PQZ, OP15, 0);
        _mockPoolSelftest(PqzSet.POOL_SELFTEST);
        assertFalse(_new(_pc(0)).poolOn(), "DEFAULT on kinds 12 / 13: off");
        assertFalse(IPqzPool(address(tok)).poolOn(), "the fixture's token: off");
    }

    function test_off_regulated_poolOff() public {
        _mockPoolSelftest(PqzSet.POOL_SELFTEST);
        assertFalse(_new(_pc(2)).poolOn());
    }

    function test_custom_maxFeeZero_regulated_field9() public {
        _mockPoolSelftest(PqzSet.POOL_SELFTEST);
        _refusedReg(_pc(1), abi.encodeWithSelector(IFactoryToken.PoolConfigInvalid.selector, uint8(9)));
        IFactoryToken.PqzPoolConfig memory p = _pc(1);
        p.maxFee = 1; // the control
        if (PqzSet.HAS_POOL) assertTrue(_new(p).poolOn());
        else _refusedReg(p, abi.encodeWithSelector(PoolUnsupportedSet.selector));
    }

    /// `CHAIN_DERIVED` with `ragequitMode = LINEAGE`: field 4 (owner 2026-12-01, review A-2); with `RAGEQUIT` taken here.
    function test_custom_chainDerivedLineage_regulated_field4() public {
        _mockPoolSelftest(PqzSet.POOL_SELFTEST);
        IFactoryToken.PqzPoolConfig memory p = _pc(1);
        (p.associationMode, p.maxFee) = (1, 1);
        _refusedReg(p, abi.encodeWithSelector(IFactoryToken.PoolConfigInvalid.selector, uint8(4)));
        p.ragequitMode = 1; // the control
        if (PqzSet.HAS_POOL) assertTrue(_new(p).poolOn());
        else _refusedReg(p, abi.encodeWithSelector(PoolUnsupportedSet.selector));
    }
}

contract PqzPoolCreateReg12Test is PqzPoolCreateRegCases {
    function _isWrapped() internal pure override returns (bool) {
        return false;
    }
}

contract PqzPoolCreateReg13Test is PqzPoolCreateRegCases {
    function _isWrapped() internal pure override returns (bool) {
        return true;
    }
}

/// PQP-0002, "the probe's answer is the chain's, never the sender's gas": the stand-in etched at the precompile burns its
/// price on op 15; over every gas limit from half the creation's full cost to the full cost, in steps of the price / 64,
/// a creation reverts (never `PoolUnsupportedOnThisChain`) or gives `poolOn() = true`, never `false`; directly and relayed
/// (`GovernanceRouter.mtxCreateToken`, a native signer, fee 0). **UNAUDITED.**
contract PqzPoolProbeSweepTest is PqzPoolFixture {
    uint256 internal constant PRICE = 1 << 24;
    bytes32 constant CREATE_TOKEN = keccak256(
        "UACreateToken(bytes32 from,address target,uint8 kind,uint64 version,bytes32 initHash,bytes32 salt,uint256 batch,uint256 nonce,uint256 validUntil,uint32 mode,address relayer,uint256 fee,address feeRecipient)"
    );
    PqzPoolPrecompile internal pq;
    GovernanceRouter internal router;
    OpenFactory internal rf; // the factory whose router is `router`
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
        (signer, signerKey) = makeAddrAndKey("pool creator");
        pq = _standIn();
        pq.setPoolSelftest(PqzSet.POOL_SELFTEST, PRICE);
    }

    function test_probeGasSweep_default() public {
        vm.skip(!PqzSet.HAS_POOL);
        _sweep(0);
    }

    function test_probeGasSweep_custom() public {
        vm.skip(!PqzSet.HAS_POOL);
        _sweep(1);
    }

    function _sweep(uint8 mode) internal {
        bytes memory args = abi.encode(_kindCfg(false, _poolCfg(mode)));
        for (uint256 relayed; relayed < 2; ++relayed) {
            uint256 full = _fullCost(args, relayed == 1);
            (uint256 on, uint256 starved) = (0, 0);
            // up to the full cost: three creations past the first limit that creates (a limit above the gas used, by the
            // 63/64 rule of each frame; bounded at twice the gas used)
            for (uint256 g = full / 2; on < 3 && g <= 2 * full; g += PRICE / 64) {
                (bool ok, bytes memory ret) = _try(args, relayed == 1, g);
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
    }

    /// The gas of one creation with ample gas (state rolled back).
    function _fullCost(bytes memory args, bool relayed) internal returns (uint256 used) {
        uint256 snap = vm.snapshotState();
        uint256 g = gasleft();
        (bool ok,) = _try(args, relayed, 1 << 30);
        used = g - gasleft();
        assertTrue(ok, "the control: the creation with ample gas");
        vm.revertToState(snap);
    }

    /// One creation at gas `g`: `(true, abi.encode(token))` or `(false, revert data)`.
    function _try(bytes memory args, bool relayed, uint256 g) internal returns (bool ok, bytes memory ret) {
        bytes32 salt = bytes32(++poolSalt);
        if (!relayed) {
            (ok, ret) = address(factory).call{gas: g}(
                abi.encodeCall(IOpenFactory.createToken, (IOpenFactory.TokenKind.NORMAL_PQZ, 1, args, salt))
            );
            return (ok, ret);
        }
        return _relay(args, salt, g);
    }

    /// `mtxCreateToken` signed by `signer` (fee 0), sent by this test as the relayer with gas `g`.
    function _relay(bytes memory args, bytes32 salt, uint256 g) internal returns (bool ok, bytes memory ret) {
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
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(signerKey, keccak256(abi.encodePacked("\x19\x01", _domain(), h)));
        return abi.encodePacked(r, s, v);
    }

    function _domain() internal view returns (bytes32) {
        (, string memory name, string memory version, uint256 chainId, address verifying, bytes32 salt,) =
            router.eip712Domain();
        return keccak256(
            abi.encode(
                keccak256(
                    "EIP712Domain(string name,string version,uint256 chainId,address verifyingContract,bytes32 salt)"
                ),
                keccak256(bytes(name)),
                keccak256(bytes(version)),
                chainId,
                verifying,
                salt
            )
        );
    }
}
