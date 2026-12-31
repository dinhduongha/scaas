// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {IOpenFactory} from "../../src/factory/IOpenFactory.sol";
import {OpenFactory} from "../../src/factory/OpenFactory.sol";
import {IFactoryToken} from "../../src/factory/IFactoryToken.sol";
import {GovernanceBits} from "../../src/governance/GovernanceBits.sol";
import {WrappedZetherToken, IWrappedZetherTokenAbi} from "../../src/zether/WrappedZetherToken.sol";
import {INormalZetherTokenAbi} from "../../src/zether/NormalZetherToken.sol";
import {IPqzToken} from "../../src/pqz/IPqzToken.sol";
import {PqzPoolTree} from "../../src/pqz/pool/PqzPoolTree.sol";
import {INormalPqzTokenAbi} from "../../src/pqz/NormalPqzToken.sol";
import {IWrappedPqzTokenAbi} from "../../src/pqz/WrappedPqzToken.sol";
import {INormalPqzRegulatedTokenAbi} from "../../src/regulated/NormalPqzRegulatedToken.sol";
import {IWrappedPqzRegulatedTokenAbi} from "../../src/regulated/WrappedPqzRegulatedToken.sol";
import {INormalZetherRegulatedTokenAbi} from "../../src/regulated/NormalZetherRegulatedToken.sol";
import {IWrappedZetherRegulatedTokenAbi} from "../../src/regulated/WrappedZetherRegulatedToken.sol";
import {RegFixture} from "../as/helpers/RegFixture.sol";
import {PqzFixture} from "../pqz/helpers/PqzFixture.sol";
import {ZetherFixture} from "../zether/helpers/ZetherFixture.sol";
import {PqzRegFixture} from "../as/confidential/PqzRegFixture.sol";
import {ZetherRegFixture} from "../as/confidential/ZetherRegFixture.sol";
import {Catalogue} from "../helpers/Catalogue.sol";
import {MockERC20} from "../helpers/Mocks.sol";

/// PQP-0001 and ZAP-0001 on the release that carries both pool fields and builds neither pool (Part S, Task 3): every kind 0-5,
/// 8-13 created through the factory with the fields as the case sets them. A kind with no pool design (0, 1, 8, 9) refuses
/// either field non-empty; a design's kinds (D_PQZ 4, 5, 12, 13; Zether 2, 3, 10, 11) refuse the other design's field
/// non-empty (`OFF` there included) with `ConfigFieldForOtherKind(4)`, and read their own: `mode > 2` `PoolConfigInvalid(1)`,
/// `CUSTOM` `ConfigFieldForOtherKind(4)` on the Zether kinds (that pool is not built; the PQZ kinds' `CUSTOM` since
/// pqz-pool L2 Task 6: `test/pqz/pool/PqzPoolCreate.t.sol`), `DEFAULT` and `OFF` with every other field zero accepted
/// (off), any other field set `PoolConfigInvalid(<its 1-based position>)`. Each negative beside the all-zero positive.
/// On the Zether kinds these releases are the four-dependency env (no pool verifier set): since zether-pool L2 Task 14
/// `ZetherPoolLib.init` reads the field, and `test_ownField_custom_refusedBeforePoolRelease` is its no-verifier-set
/// case; the five-dependency releases are `test/zether/pool/PoolCreate.t.sol`'s. **UNAUDITED.**
abstract contract PoolCases is Test {
    uint8 internal constant D_NONE = 0;
    uint8 internal constant D_ZETHER = 1;
    uint8 internal constant D_PQZ = 2;
    uint256 internal poolSalt;

    function _factory() internal view virtual returns (OpenFactory);
    function _design() internal pure virtual returns (uint8);
    function _n() internal pure virtual returns (uint256);
    function _kindAt(uint256 i) internal pure virtual returns (IOpenFactory.TokenKind);
    function _cfgAt(uint256 i) internal virtual returns (IFactoryToken.TokenConfig memory);

    function _create(uint256 i, IFactoryToken.TokenConfig memory c) internal returns (address) {
        return _factory().createToken(_kindAt(i), 1, abi.encode(c), bytes32(++poolSalt));
    }

    function _refused(uint256 i, IFactoryToken.TokenConfig memory c, bytes memory err) internal {
        vm.expectRevert(err);
        _factory().createToken(_kindAt(i), 1, abi.encode(c), bytes32(++poolSalt));
    }

    function _other4() internal pure returns (bytes memory) {
        return abi.encodeWithSelector(IFactoryToken.ConfigFieldForOtherKind.selector, uint8(4));
    }

    function _invalid(uint8 field) internal pure returns (bytes memory) {
        return abi.encodeWithSelector(IFactoryToken.PoolConfigInvalid.selector, field);
    }

    /// `PqzPoolConfig`'s field at 1-based position `f` set to a non-zero value (`mode` to `m`).
    function _setPqz(IFactoryToken.TokenConfig memory c, uint8 f, uint8 m) internal pure {
        IFactoryToken.PqzPoolConfig memory p = c.conf.pqzPool;
        if (f == 1) p.mode = m;
        if (f == 2) p.hashMatrix = 1;
        if (f == 3) p.hashKind = 1;
        if (f == 4) p.ragequitMode = 1;
        if (f == 5) p.associationMode = 1;
        if (f == 6) p.aspUA = bytes32(uint256(0xA5));
        if (f == 7) p.auditorLink = true;
        if (f == 8) p.denominations = new uint64[](1);
        if (f == 9) p.maxFee = 1;
    }

    /// `ZetherPoolConfig`'s field at 1-based position `f` set to a non-zero value (`mode` to `m`).
    function _setZether(IFactoryToken.TokenConfig memory c, uint8 f, uint8 m) internal pure {
        IFactoryToken.ZetherPoolConfig memory z = c.conf.zetherPool;
        if (f == 1) z.mode = m;
        if (f == 2) z.denominations = new uint64[](1);
        if (f == 3) z.ragequitMode = 1;
        if (f == 4) z.auditorLink = true;
        if (f == 5) z.associationMode = 1;
        if (f == 6) z.aspUA = bytes32(uint256(0xA5));
        if (f == 7) z.depositProofSystem = 1;
    }

    /// The other design's field (both on a kind with no design), at each position, `mode` as 1 and as 2.
    function _foreign(uint256 i, bool pqzField) internal {
        uint8 last = pqzField ? 9 : 7;
        for (uint8 f = 1; f <= last; ++f) {
            for (uint8 m = 1; m <= (f == 1 ? 2 : 1); ++m) {
                IFactoryToken.TokenConfig memory c = _cfgAt(i);
                if (pqzField) _setPqz(c, f, m);
                else _setZether(c, f, m);
                _refused(i, c, _other4());
            }
        }
    }

    function test_allZeroPoolFields_accepted_everyKind() public {
        for (uint256 i; i < _n(); ++i) {
            assertTrue(_create(i, _cfgAt(i)) != address(0));
        }
    }

    function test_poolField_nonEmpty_onKindsWithoutThatDesign_reverts() public {
        for (uint256 i; i < _n(); ++i) {
            _create(i, _cfgAt(i)); // the control
            if (_design() != D_PQZ) _foreign(i, true);
            if (_design() != D_ZETHER) _foreign(i, false);
        }
    }

    /// CTR-PQZ-0082: the PQZ kinds' `pqzProofCarry` set on any other kind (its values on a PQZ kind: `PqzProofCarry.t.sol`).
    function test_pqzProofCarry_onOtherKinds_reverts() public {
        if (_design() == D_PQZ) return;
        for (uint256 i; i < _n(); ++i) {
            for (uint8 v = 1; v <= 2; ++v) {
                IFactoryToken.TokenConfig memory c = _cfgAt(i);
                c.conf.pqzProofCarry = v;
                _refused(i, c, _other4());
            }
            _create(i, _cfgAt(i)); // the control
        }
    }

    function test_zetherPool_mode2_onPqzKind_reverts() public {
        if (_design() != D_PQZ) return;
        for (uint256 i; i < _n(); ++i) {
            IFactoryToken.TokenConfig memory c = _cfgAt(i);
            c.conf.zetherPool.mode = 2;
            _refused(i, c, _other4());
        }
    }

    function test_pqzPool_mode2_onZetherKind_reverts() public {
        if (_design() != D_ZETHER) return;
        for (uint256 i; i < _n(); ++i) {
            IFactoryToken.TokenConfig memory c = _cfgAt(i);
            c.conf.pqzPool.mode = 2;
            _refused(i, c, _other4());
        }
    }

    function _setOwn(IFactoryToken.TokenConfig memory c, uint8 f, uint8 m) internal pure {
        if (_design() == D_PQZ) _setPqz(c, f, m);
        else _setZether(c, f, m);
    }

    function test_ownField_defaultAndOff_acceptedOff() public {
        if (_design() == D_NONE) return;
        for (uint256 i; i < _n(); ++i) {
            for (uint8 m; m <= 2; m += 2) {
                IFactoryToken.TokenConfig memory c = _cfgAt(i);
                _setOwn(c, 1, m);
                assertTrue(_create(i, c) != address(0));
            }
        }
    }

    /// The Zether kinds only: the PQZ kinds build their pool since pqz-pool L2 Task 6, whose `CUSTOM` vectors replace this
    /// row for them (`test/pqz/pool/PqzPoolCreate.t.sol`).
    function test_ownField_custom_refusedBeforePoolRelease() public {
        if (_design() != D_ZETHER) return;
        for (uint256 i; i < _n(); ++i) {
            IFactoryToken.TokenConfig memory c = _cfgAt(i);
            _setOwn(c, 1, 1);
            _refused(i, c, _other4());
        }
    }

    /// `DEFAULT` and `OFF` with one other field set: `PoolConfigInvalid` at that field; the field alone in each row, so the
    /// first non-zero one is the one set (the last field included).
    function test_ownField_defaultOrOff_nonZeroField_reverts() public {
        if (_design() == D_NONE) return;
        uint8 last = _design() == D_PQZ ? 9 : 7;
        for (uint256 i; i < _n(); ++i) {
            for (uint8 m; m <= 2; m += 2) {
                for (uint8 f = 2; f <= last; ++f) {
                    IFactoryToken.TokenConfig memory c = _cfgAt(i);
                    _setOwn(c, 1, m);
                    _setOwn(c, f, 0);
                    _refused(i, c, _invalid(f));
                }
            }
        }
    }

    function test_ownField_mode3_reverts() public {
        if (_design() == D_NONE) return;
        for (uint256 i; i < _n(); ++i) {
            for (uint256 k; k < 2; ++k) {
                IFactoryToken.TokenConfig memory c = _cfgAt(i);
                _setOwn(c, 1, k == 0 ? 3 : 255);
                _refused(i, c, _invalid(1));
            }
        }
    }
}

/// Kinds 0, 1, 8, 9: no pool design.
contract PoolConfigPlainTest is RegFixture, PoolCases {
    function _factory() internal view override returns (OpenFactory) {
        return f;
    }

    function _design() internal pure override returns (uint8) {
        return D_NONE;
    }

    function _n() internal pure override returns (uint256) {
        return 4;
    }

    function _kindAt(uint256 i) internal pure override returns (IOpenFactory.TokenKind) {
        return [
            IOpenFactory.TokenKind.NORMAL,
            IOpenFactory.TokenKind.WRAPPED,
            IOpenFactory.TokenKind.NORMAL_REGULATED,
            IOpenFactory.TokenKind.WRAPPED_REGULATED
        ][i];
    }

    function _cfgAt(uint256 i) internal view override returns (IFactoryToken.TokenConfig memory c) {
        if (i == 2) return _cfg8();
        if (i == 3) return _cfg9();
        (c.name, c.symbol) = ("P", "P");
        c.features = 1 << GovernanceBits.PAYABLE;
        if (i == 1) {
            c.legs = new IFactoryToken.Leg[](1);
            c.legs[0] = IFactoryToken.Leg(address(usd), 1, 1);
        }
    }
}

/// Kinds 4, 5.
contract PoolConfigPqzTest is PqzFixture, PoolCases {
    function setUp() public {
        _stack();
        _releaseWrapped();
    }

    function _factory() internal view override returns (OpenFactory) {
        return factory;
    }

    function _design() internal pure override returns (uint8) {
        return D_PQZ;
    }

    function _n() internal pure override returns (uint256) {
        return 2;
    }

    function _kindAt(uint256 i) internal pure override returns (IOpenFactory.TokenKind) {
        return i == 0 ? IOpenFactory.TokenKind.NORMAL_PQZ : IOpenFactory.TokenKind.WRAPPED_PQZ;
    }

    function _cfgAt(uint256 i) internal override returns (IFactoryToken.TokenConfig memory c) {
        c = _cfg(uint256(1) << 40);
        if (i == 1) {
            c.features = 1 << GovernanceBits.PAYABLE;
            (c.lockedFeatures, c.roles.minter) = (0, 0);
            c.legs = new IFactoryToken.Leg[](1);
            c.legs[0] = IFactoryToken.Leg(address(new MockERC20("USD", "USD", 6)), 1, 1);
        }
    }
}

/// Kind 12 (`PqzRegFixture`, Normal).
contract PoolConfigPqzReg12Test is PqzRegFixture, PoolCases {
    function _isWrapped() internal pure override returns (bool) {
        return false;
    }

    function _factory() internal view override returns (OpenFactory) {
        return factory;
    }

    function _design() internal pure override returns (uint8) {
        return D_PQZ;
    }

    function _n() internal pure override returns (uint256) {
        return 1;
    }

    function _kindAt(uint256) internal pure override returns (IOpenFactory.TokenKind) {
        return _kind();
    }

    function _cfgAt(uint256) internal view override returns (IFactoryToken.TokenConfig memory) {
        return _regCfg();
    }
}

/// Kind 13 (`PqzRegFixture`, Wrapped).
contract PoolConfigPqzReg13Test is PqzRegFixture, PoolCases {
    function _isWrapped() internal pure override returns (bool) {
        return true;
    }

    function _factory() internal view override returns (OpenFactory) {
        return factory;
    }

    function _design() internal pure override returns (uint8) {
        return D_PQZ;
    }

    function _n() internal pure override returns (uint256) {
        return 1;
    }

    function _kindAt(uint256) internal pure override returns (IOpenFactory.TokenKind) {
        return _kind();
    }

    function _cfgAt(uint256) internal view override returns (IFactoryToken.TokenConfig memory) {
        return _regCfg();
    }
}

/// Kinds 2, 3.
contract PoolConfigZetherTest is ZetherFixture, PoolCases {
    MockERC20 internal leg;

    function setUp() public {
        _stack();
        Catalogue.release(
            factory, IOpenFactory.TokenKind.WRAPPED_ZETHER, 1, _zenv(), type(WrappedZetherToken).creationCode
        );
        leg = new MockERC20("USD", "USD", 6);
    }

    function _factory() internal view override returns (OpenFactory) {
        return factory;
    }

    function _design() internal pure override returns (uint8) {
        return D_ZETHER;
    }

    function _n() internal pure override returns (uint256) {
        return 2;
    }

    function _kindAt(uint256 i) internal pure override returns (IOpenFactory.TokenKind) {
        return i == 0 ? IOpenFactory.TokenKind.NORMAL_ZETHER : IOpenFactory.TokenKind.WRAPPED_ZETHER;
    }

    function _cfgAt(uint256 i) internal view override returns (IFactoryToken.TokenConfig memory c) {
        c = _cfg(false, uint256(1) << 40);
        if (i == 1) {
            c.features = 1 << GovernanceBits.PAYABLE;
            (c.lockedFeatures, c.roles.minter) = (0, 0);
            c.legs = new IFactoryToken.Leg[](1);
            c.legs[0] = IFactoryToken.Leg(address(leg), 1, 1);
        }
    }
}

/// Kind 10 (`ZetherRegFixture`, Normal).
contract PoolConfigZetherReg10Test is ZetherRegFixture, PoolCases {
    function _isWrapped() internal pure override returns (bool) {
        return false;
    }

    function _factory() internal view override returns (OpenFactory) {
        return factory;
    }

    function _design() internal pure override returns (uint8) {
        return D_ZETHER;
    }

    function _n() internal pure override returns (uint256) {
        return 1;
    }

    function _kindAt(uint256) internal pure override returns (IOpenFactory.TokenKind) {
        return _kind();
    }

    function _cfgAt(uint256) internal view override returns (IFactoryToken.TokenConfig memory) {
        return _regCfg(false, uint256(1) << 40);
    }
}

/// Kind 11 (`ZetherRegFixture`, Wrapped).
contract PoolConfigZetherReg11Test is ZetherRegFixture, PoolCases {
    function _isWrapped() internal pure override returns (bool) {
        return true;
    }

    function _factory() internal view override returns (OpenFactory) {
        return factory;
    }

    function _design() internal pure override returns (uint8) {
        return D_ZETHER;
    }

    function _n() internal pure override returns (uint256) {
        return 1;
    }

    function _kindAt(uint256) internal pure override returns (IOpenFactory.TokenKind) {
        return _kind();
    }

    function _cfgAt(uint256) internal view override returns (IFactoryToken.TokenConfig memory) {
        return _regCfg(false, uint256(1) << 40);
    }
}

/// PQP-0001's field order (review X-4): `pqzPool` then `zetherPool`, after `pqzProofCarry` (CTR-PQZ-0082). The create-config vector's `initArgs`
/// (written from `IFactoryToken.TokenConfig` by `CreateConfigKat.t.sol`, every pool field set) decodes, field by field, to
/// the vector's named `conf.pqzPool` and `conf.zetherPool`, as the node, `ua-rs`, `clientkeys` and the SDK encode them.
contract PoolConfigFieldOrderTest is Test {
    function test_fieldOrder() public view {
        string memory j = vm.readFile("../vectors/factory/create_config.json");
        IFactoryToken.TokenConfig memory c =
            abi.decode(vm.parseJsonBytes(j, ".token.initArgs"), (IFactoryToken.TokenConfig));
        string memory p = ".token.config.conf.pqzPool.";
        IFactoryToken.PqzPoolConfig memory q = c.conf.pqzPool;
        assertEq(q.mode, vm.parseJsonUint(j, string.concat(p, "mode")));
        assertEq(q.hashMatrix, vm.parseJsonUint(j, string.concat(p, "hashMatrix")));
        assertEq(q.hashKind, vm.parseJsonUint(j, string.concat(p, "hashKind")));
        assertEq(q.ragequitMode, vm.parseJsonUint(j, string.concat(p, "ragequitMode")));
        assertEq(q.associationMode, vm.parseJsonUint(j, string.concat(p, "associationMode")));
        assertEq(q.aspUA, vm.parseJsonBytes32(j, string.concat(p, "aspUA")));
        assertEq(q.auditorLink, vm.parseJsonBool(j, string.concat(p, "auditorLink")));
        uint256[] memory d = vm.parseJsonUintArray(j, string.concat(p, "denominations"));
        assertEq(q.denominations.length, d.length);
        for (uint256 i; i < d.length; ++i) {
            assertEq(q.denominations[i], d[i]);
        }
        assertEq(q.maxFee, vm.parseJsonUint(j, string.concat(p, "maxFee")));
        p = ".token.config.conf.zetherPool.";
        IFactoryToken.ZetherPoolConfig memory z = c.conf.zetherPool;
        assertEq(z.mode, vm.parseJsonUint(j, string.concat(p, "mode")));
        d = vm.parseJsonUintArray(j, string.concat(p, "denominations"));
        assertEq(z.denominations.length, d.length);
        for (uint256 i; i < d.length; ++i) {
            assertEq(z.denominations[i], d[i]);
        }
        assertEq(z.ragequitMode, vm.parseJsonUint(j, string.concat(p, "ragequitMode")));
        assertEq(z.auditorLink, vm.parseJsonBool(j, string.concat(p, "auditorLink")));
        assertEq(z.associationMode, vm.parseJsonUint(j, string.concat(p, "associationMode")));
        assertEq(z.aspUA, vm.parseJsonBytes32(j, string.concat(p, "aspUA")));
        assertEq(z.depositProofSystem, vm.parseJsonUint(j, string.concat(p, "depositProofSystem")));
        // every field of both set in the vector, so a swapped or dropped field cannot decode to the same values
        assertTrue(q.mode != 0 && q.maxFee != 0 && z.mode != 0 && z.depositProofSystem != 0);
    }
}

/// Part S review round 1 (Fable D, "Not read"): each pool design's face declares `PoolConfigInvalid(uint8)` in its ABI-only
/// interface (`script/modules/face_abi.json`, `gen_faces.py`) beside `ConfigFieldForOtherKind`, so a client decodes the
/// creation's refusal from the token's ABI. A face without it does not compile here. **UNAUDITED.**
contract PoolConfigInvalidInFaceAbiTest is Test {
    function test_poolConfigInvalid_inEveryPoolFace() public pure {
        bytes4 want = IFactoryToken.PoolConfigInvalid.selector;
        assertEq(INormalPqzTokenAbi.PoolConfigInvalid.selector, want);
        assertEq(IWrappedPqzTokenAbi.PoolConfigInvalid.selector, want);
        assertEq(INormalPqzRegulatedTokenAbi.PoolConfigInvalid.selector, want);
        assertEq(IWrappedPqzRegulatedTokenAbi.PoolConfigInvalid.selector, want);
        assertEq(INormalZetherTokenAbi.PoolConfigInvalid.selector, want);
        assertEq(IWrappedZetherTokenAbi.PoolConfigInvalid.selector, want);
        assertEq(INormalZetherRegulatedTokenAbi.PoolConfigInvalid.selector, want);
        assertEq(IWrappedZetherRegulatedTokenAbi.PoolConfigInvalid.selector, want);
    }

    /// Review B-4: the errors a PQZ face bubbles from its linked libraries (op 13's answer in `PqzPoolTree`, `validateEnv`'s
    /// publish order in `PqzPoolInitLib`) are in its ABI too.
    function test_pqzPoolLibraryErrors_inEveryPqzFace() public pure {
        bytes4[4] memory w = [
            PqzPoolTree.PoolMerkleHashFailed.selector,
            IPqzToken.PublishEnvVerifierNoPrecompile.selector,
            IPqzToken.PublishPrecompileUnread.selector,
            IPqzToken.PublishPoolScheduleNotInForce.selector
        ];
        bytes4[4] memory a = [
            INormalPqzTokenAbi.PoolMerkleHashFailed.selector,
            INormalPqzTokenAbi.PublishEnvVerifierNoPrecompile.selector,
            INormalPqzTokenAbi.PublishPrecompileUnread.selector,
            INormalPqzTokenAbi.PublishPoolScheduleNotInForce.selector
        ];
        bytes4[4] memory b = [
            IWrappedPqzTokenAbi.PoolMerkleHashFailed.selector,
            IWrappedPqzTokenAbi.PublishEnvVerifierNoPrecompile.selector,
            IWrappedPqzTokenAbi.PublishPrecompileUnread.selector,
            IWrappedPqzTokenAbi.PublishPoolScheduleNotInForce.selector
        ];
        bytes4[4] memory c = [
            INormalPqzRegulatedTokenAbi.PoolMerkleHashFailed.selector,
            INormalPqzRegulatedTokenAbi.PublishEnvVerifierNoPrecompile.selector,
            INormalPqzRegulatedTokenAbi.PublishPrecompileUnread.selector,
            INormalPqzRegulatedTokenAbi.PublishPoolScheduleNotInForce.selector
        ];
        bytes4[4] memory d = [
            IWrappedPqzRegulatedTokenAbi.PoolMerkleHashFailed.selector,
            IWrappedPqzRegulatedTokenAbi.PublishEnvVerifierNoPrecompile.selector,
            IWrappedPqzRegulatedTokenAbi.PublishPrecompileUnread.selector,
            IWrappedPqzRegulatedTokenAbi.PublishPoolScheduleNotInForce.selector
        ];
        for (uint256 i; i < 4; ++i) {
            assertTrue(w[i] == a[i] && w[i] == b[i] && w[i] == c[i] && w[i] == d[i]);
        }
    }
}
