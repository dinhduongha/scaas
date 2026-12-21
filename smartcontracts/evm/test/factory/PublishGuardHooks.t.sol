// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {PublishGuard} from "../../script/pqz/PublishGuard.sol";

/// A factory that declares `createPublicWraps`: `publicWraps(address)` answers six words.
contract SixWordFactory {
    function publicWraps(address) external pure returns (address[6] memory w) {
        return w;
    }
}

/// A hook pair whose answers are set per test: `publicWrapGas()` burns `burn` gas then answers one word;
/// `publicWrapConfig` answers `ret` raw (the bytes returned exactly as stored).
contract RawHook {
    uint256 internal burn;
    bytes internal ret;

    constructor(uint256 burn_, bytes memory ret_) {
        burn = burn_;
        ret = ret_;
    }

    function publicWrapGas() external view returns (uint256) {
        uint256 end = gasleft() > burn ? gasleft() - burn : 0;
        while (gasleft() > end) {}
        return 1;
    }

    function publicWrapConfig(address, uint8) external view returns (bytes memory) {
        bytes memory r = ret;
        assembly ("memory-safe") {
            return(add(r, 32), mload(r))
        }
    }
}

/// Review Codex D-2 / Fable D-7 (PWR-0005, PWR-0008, PWR-0016): the publish guard's hook check holds a candidate to the
/// factory's own reads: `publicWrapGas()` within the factory's 30,000-gas stipend, the config one ABI `bytes` of exactly
/// `64 + ⌈len / 32⌉ · 32` bytes with offset 32 and a non-empty body. A candidate the factory would refuse on every creation
/// is `PUBLISH_WRAP_HOOKLESS`; the well-formed pair is the control. UNAUDITED.
contract PublishGuardHooksTest is Test {
    SixWordFactory internal f;

    function setUp() public {
        f = new SixWordFactory();
    }

    function _check(uint256 burn, bytes memory ret) internal returns (string memory) {
        return PublishGuard.wrapHooks(address(f), 5, address(new RawHook(burn, ret)));
    }

    function test_wrapHooks_holdsTheCandidateToTheFactorysReads() public {
        bytes memory good = abi.encode(bytes("config"));
        assertEq(_check(0, good), "", "the control: a cheap gas hook and one exact ABI bytes");
        assertEq(_check(40_000, good), PublishGuard.WRAP_HOOKLESS, "publicWrapGas over the factory's stipend");
        assertEq(_check(0, bytes.concat(good, bytes32(0))), PublishGuard.WRAP_HOOKLESS, "one trailing word");
        bytes memory off = abi.encode(uint256(64), uint256(6), bytes32(0), bytes32("config"));
        assertEq(_check(0, off), PublishGuard.WRAP_HOOKLESS, "an offset other than 32");
        assertEq(
            _check(0, abi.encode(uint256(32), uint256(1_000))), PublishGuard.WRAP_HOOKLESS, "a length past the end"
        );
    }
}
