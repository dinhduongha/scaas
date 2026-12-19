// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {IOpenFactory} from "../../../src/factory/IOpenFactory.sol";
import {PqzSet} from "../../../src/pqz/PqzSet.sol";
import {IPqzPool} from "../../../src/pqz/pool/IPqzPool.sol";
import {PqzRegFixture} from "../../as/confidential/PqzRegFixture.sol";
import {PqzPoolFixture} from "./PqzPoolFixture.sol";

/// Controller call 11 (pqz-pool L2 Task 6): the existing PQZ suites keep running with the pool off. The shared fixtures'
/// `_mockSelfTest()` answers op 15 with the zero word (a schedule without the pool rows), so a `DEFAULT` token of
/// `PqzFixture` resolves off; the control: without that mock the same creation reverts `ProbeGasLow`; with the word the
/// pool turns on. **UNAUDITED.**
contract PqzPoolExistingSuitesTest is PqzPoolFixture {
    function setUp() public {
        _stack();
    }

    function test_pqzFixtureToken_isPoolOff() public {
        tok = _newToken("existing");
        assertFalse(IPqzPool(address(tok)).poolOn());
    }

    function test_mockPoolSelftest_turnsPoolOn() public {
        vm.skip(!PqzSet.HAS_POOL);
        _mockPoolSelftest(PqzSet.POOL_SELFTEST);
        tok = _newToken("existing");
        assertTrue(IPqzPool(address(tok)).poolOn());
    }
}

/// The control: the fixture's stack without the op 15 mock (no code at the precompile's address answers no word).
contract PqzPoolUnmockedOp15Test is PqzPoolFixture {
    function setUp() public {
        noOp15Mock = true;
        _stack();
    }

    function test_unmockedOp15_isProbeGasLow() public {
        vm.skip(!PqzSet.HAS_POOL);
        vm.expectPartialRevert(IOpenFactory.ProbeGasLow.selector);
        factory.createToken(IOpenFactory.TokenKind.NORMAL_PQZ, 1, abi.encode(_cfg(uint256(1) << 40)), "unmocked");
    }
}

/// Kind 12 / 13 of `PqzRegFixture`: its `setUp` token is off (no op 15 call on a regulated kind).
contract PqzPoolExistingRegTest is PqzRegFixture {
    function _isWrapped() internal pure override returns (bool) {
        return false;
    }

    function test_pqzRegFixtureToken_isPoolOff() public view {
        assertFalse(IPqzPool(address(tok)).poolOn());
    }
}
