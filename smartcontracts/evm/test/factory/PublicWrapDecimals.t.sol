// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {IOpenFactory} from "../../src/factory/IOpenFactory.sol";
import {IWrappedToken} from "../../src/metatx/IWrappedToken.sol";
import {PublicWrapConfig} from "../../src/factory/PublicWrapConfig.sol";

/// A factory that knows no token (the hook's only read of the factory).
contract NoTokenFactoryD {
    function versionOf(address) external pure returns (IOpenFactory.TokenKind, uint64) {
        return (IOpenFactory.TokenKind(0), 0);
    }
}

/// `decimals()` answers `size` bytes successfully, the first word `word` (a 32-byte answer is the control).
contract SizedDecimals {
    uint256 internal immutable size;
    uint256 internal immutable word;

    constructor(uint256 size_, uint256 word_) {
        (size, word) = (size_, word_);
    }

    function decimals() external view returns (uint8) {
        uint256 n = size;
        uint256 w = word;
        assembly ("memory-safe") {
            mstore(0, w)
            return(0, n)
        }
    }

    function symbol() external pure returns (string memory) {
        return "USD";
    }
}

/// The hook in its own frame, as a release's `publicWrapConfig` runs it.
contract ConfigFrame {
    function config(address factory, address u, uint8 d) external view returns (bytes memory) {
        return PublicWrapConfig.config(factory, u, d, false);
    }
}

/// Review Codex A-3 (owner 2026-12-21; PWR-0010): the hook copies at most one word of the `decimals()` answer and checks
/// `returndatasize()` apart. A successful answer of 320 KiB, which the token can afford and the hook could not copy with the
/// gas the call hands back, is `DecimalsUnreadable(u)`; the 32-byte answer is the control (a config, at the same gas), and a
/// value above 255 or a 64-byte answer is refused too. **UNAUDITED.**
contract PublicWrapDecimalsTest is Test {
    NoTokenFactoryD internal fac = new NoTokenFactoryD();
    ConfigFrame internal hook = new ConfigFrame();
    uint256 internal constant GAS = 300_000;

    function _call(address u) internal view returns (bool ok, bytes memory ret) {
        (ok, ret) = address(hook).staticcall{gas: GAS}(abi.encodeCall(ConfigFrame.config, (address(fac), u, 6)));
    }

    function _refused(address u, string memory why) internal view {
        (bool ok, bytes memory ret) = _call(u);
        assertFalse(ok, why);
        assertEq(ret, abi.encodeWithSelector(IWrappedToken.DecimalsUnreadable.selector, u), why);
    }

    function test_decimals_oneWordCopied_anOversizedAnswerIsUnreadable() public {
        address good = address(new SizedDecimals(32, 18));
        (bool ok, bytes memory ret) = _call(good);
        assertTrue(ok, "the control: one word, a config at the same gas");
        assertGt(abi.decode(ret, (bytes)).length, 0, "the control's config");
        _refused(address(new SizedDecimals(320 * 1024, 18)), "a 320 KiB answer");
        _refused(address(new SizedDecimals(64, 18)), "two words");
        _refused(address(new SizedDecimals(32, 256)), "a value above 255");
        _refused(address(new SizedDecimals(0, 18)), "no data");
    }
}
