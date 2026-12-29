// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {IOpenFactory} from "../../../src/factory/IOpenFactory.sol";
import {IFactoryToken, ENV_ZETHER_POOL} from "../../../src/factory/IFactoryToken.sol";
import {NormalZetherToken} from "../../../src/zether/NormalZetherToken.sol";
import {IZetherToken} from "../../../src/zether/IZetherToken.sol";
import {IZetherPool} from "../../../src/zether/pool/IZetherPool.sol";
import {PoolVerifierTwin} from "./harness/PoolVerifierTwin.sol";
import {Catalogue, instanceEnv} from "../../helpers/Catalogue.sol";
import {EnvKit} from "../../helpers/EnvKit.sol";
import {ZetherFixture, ZUID} from "../helpers/ZetherFixture.sol";

/// @notice zether-pool L2 Task 13 (ZAP-0009 "The slot", CTR-TOK-0029's Change, owner 2026-12-06): the env takes a fifth
///         dependency, `deps[ENV_ZETHER_POOL]` (index 4, the Zether pool's verifier set); the format holds seven since the taxed payment (ZTX-0025), no eighth, and a
///         release of kinds 2 and 3 still validates four (no pool verifier set published) or five with code at the fifth. UNAUDITED.
contract PoolEnvCapTest is ZetherFixture {
    function setUp() public {
        _deploy(false);
    }

    /// The fixture's Zether env with `n` dependencies: the four of the curve, then any contract with code.
    function _env(uint256 n) internal returns (IFactoryToken.Env memory e) {
        e = _zenv();
        address[] memory d = new address[](n);
        for (uint256 i; i < n; ++i) {
            // a pool verifier set from the fifth on (Task 14: `DEFAULT` on kind 2 probes it at creation)
            d[i] = i < 4 ? e.deps[i] : address(new PoolVerifierTwin(address(0x0b), address(0x0c), address(0x0f)));
        }
        e.deps = d;
    }

    function _publish(uint16 v, IFactoryToken.Env memory e) internal {
        vm.prank(registrar);
        factory.publishTokenEnv(IOpenFactory.TokenKind.NORMAL_ZETHER, v, EnvKit.uidOf(address(factory)), e);
    }

    function test_envTakesFiveDeps() public {
        assertEq(ENV_ZETHER_POOL, 4, "the pool's slot");
        _publish(2, _env(4)); // positive control: four
        _publish(3, _env(5));
        assertEq(factory.latestTokenEnvVersion(IOpenFactory.TokenKind.NORMAL_ZETHER), 3);
    }

    /// The format's bound (seven published is the control); kinds 2 and 3 refuse six and seven at `validateEnv`.
    function test_envRefusesEight() public {
        _publish(2, _env(7));
        IFactoryToken.Env memory e = _env(8);
        vm.prank(registrar);
        vm.expectRevert(IOpenFactory.EnvInvalid.selector);
        factory.publishTokenEnv(IOpenFactory.TokenKind.NORMAL_ZETHER, 3, EnvKit.uidOf(address(factory)), e);
    }

    function test_cloneOfFiveDepsInitializes() public {
        Catalogue.release(
            factory, IOpenFactory.TokenKind.NORMAL_ZETHER, 2, _env(5), type(NormalZetherToken).creationCode
        );
        NormalZetherToken t = NormalZetherToken(
            factory.createToken(IOpenFactory.TokenKind.NORMAL_ZETHER, 2, abi.encode(_cfg(false, 1 << 40)), "five")
        );
        IFactoryToken.ChainEnv memory c = t.chainEnv();
        assertEq(c.deps.length, 5, "the clone's env");
        assertTrue(c.deps[ENV_ZETHER_POOL].code.length != 0, "the fifth dependency");
        assertTrue(IZetherPool(address(t)).poolOn(), "DEFAULT: on over the set (Task 14)");
        assertEq(c.deps[0], address(ver), "the four keep their places");
    }

    function test_validateEnvFourOrFive() public {
        IFactoryToken.ChainEnv memory c = instanceEnv(_env(4), ZUID, address(0));
        normalImpl.validateEnv(c); // four: no pool verifier set published
        c = instanceEnv(_env(5), ZUID, address(0));
        normalImpl.validateEnv(c); // five, code at the fifth
        c.deps[ENV_ZETHER_POOL] = address(0xF1F7); // a fifth without code
        vm.expectRevert(IZetherToken.BadInit.selector);
        normalImpl.validateEnv(c);
        c = instanceEnv(_env(3), ZUID, address(0));
        vm.expectRevert(IZetherToken.BadInit.selector);
        normalImpl.validateEnv(c);
        for (uint256 n = 6; n < 8; ++n) {
            c = instanceEnv(_env(n), ZUID, address(0));
            vm.expectRevert(IZetherToken.BadInit.selector);
            normalImpl.validateEnv(c);
        }
    }
}
