// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {IOpenFactory} from "../../../src/factory/IOpenFactory.sol";
import {IFactoryToken} from "../../../src/factory/IFactoryToken.sol";
import {GovernanceBits} from "../../../src/governance/GovernanceBits.sol";
import {PqzCore} from "../../../src/pqz/PqzCore.sol";
import {IPqzPool} from "../../../src/pqz/pool/IPqzPool.sol";
import {PqzFixture} from "../helpers/PqzFixture.sol";
import {MockERC20} from "../../helpers/Mocks.sol";
import {nid} from "../../helpers/Ids.sol";
import {PqzPoolPrecompileKit} from "./PqzPoolPrecompile.sol";
import {PoolSinkKey} from "../../../script/pqz/PoolSinkKey.sol";
import {PQZ_UID} from "../helpers/PqzRegistryBase.sol";

/// @notice The pool's creation stack (pqz-pool L2 Task 6): `PqzFixture`'s PQZ stack (the precompile mocked, op 15 the zero
///         word unless `noOp15Mock`), the creation configs of kinds 4 / 5 with a pool field, and the stand-in kit (op 15
///         that burns its price). UNAUDITED.
abstract contract PqzPoolFixture is PqzFixture, PqzPoolPrecompileKit {
    uint256 internal poolSalt;

    /// The stack's releases name the sink key of `PQZ_UID` (PQP-0005; Task 7), stored before them.
    function _stack() internal virtual override {
        poolSink = PoolSinkKey.write(PQZ_UID);
        super._stack();
    }

    /// The pool field of `mode`, every other field zero.
    function _poolCfg(uint8 mode) internal pure returns (IFactoryToken.PqzPoolConfig memory p) {
        p.mode = mode;
        p.denominations = new uint64[](0);
    }

    /// Kind 4 (`wrapped` false) or 5: the fixture's config, the pool field `p`; kind 5 with one 1:1 `MockERC20` leg.
    function _kindCfg(bool wrapped, IFactoryToken.PqzPoolConfig memory p)
        internal
        returns (IFactoryToken.TokenConfig memory c)
    {
        c = _cfg(uint256(1) << 40);
        if (wrapped) {
            c.features = 1 << GovernanceBits.PAYABLE;
            (c.lockedFeatures, c.roles.minter) = (0, 0);
            c.legs = new IFactoryToken.Leg[](1);
            c.legs[0] = IFactoryToken.Leg(address(new MockERC20("USD", "USD", 6)), 1, 1);
        }
        c.conf.pqzPool = p;
    }

    /// The same, `OFFCHAIN` (class `offchain-token` without the opening; its verifier a native id).
    function _offCfg(bool wrapped, IFactoryToken.PqzPoolConfig memory p)
        internal
        returns (IFactoryToken.TokenConfig memory c)
    {
        c = _kindCfg(wrapped, p);
        (c.conf.pqzVerifyMode, c.conf.pqzVerifierUA, c.conf.pqzOwnKey) =
        (PqzCore.OFFCHAIN, nid(address(0x0FF5EE)), true);
    }

    function _kindOf(bool wrapped) internal pure returns (IOpenFactory.TokenKind) {
        return wrapped ? IOpenFactory.TokenKind.WRAPPED_PQZ : IOpenFactory.TokenKind.NORMAL_PQZ;
    }

    function _create(bool wrapped, IFactoryToken.TokenConfig memory c) internal returns (IPqzPool) {
        return IPqzPool(factory.createToken(_kindOf(wrapped), 1, abi.encode(c), bytes32(++poolSalt)));
    }

    function _refused(bool wrapped, IFactoryToken.TokenConfig memory c, bytes memory err) internal {
        vm.expectRevert(err);
        factory.createToken(_kindOf(wrapped), 1, abi.encode(c), bytes32(++poolSalt));
    }

    function _invalid(uint8 field) internal pure returns (bytes memory) {
        return abi.encodeWithSelector(IFactoryToken.PoolConfigInvalid.selector, field);
    }

    function _sameConfig(IPqzPool t, IFactoryToken.PqzPoolConfig memory p) internal view {
        assertEq(abi.encode(t.poolConfig()), abi.encode(p), "poolConfig() is the field as created");
    }

    /// `nid` of an address, for an `aspUA` that no registry holds.
    function _stranger() internal pure returns (bytes32) {
        return nid(address(0xA5));
    }
}
