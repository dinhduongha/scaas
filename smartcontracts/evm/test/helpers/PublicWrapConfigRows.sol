// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {MockERC20} from "./Mocks.sol";

/// An underlying whose `symbol()` answers `answer` as raw bytes, or reverts (PWR-0009's symbol rule rows).
contract SymbolAnswer {
    uint8 public decimals;
    bytes internal answer;
    bool internal reverts;

    constructor(uint8 d, bytes memory a, bool r) {
        (decimals, answer, reverts) = (d, a, r);
    }

    function symbol() external view returns (string memory) {
        if (reverts) revert("no symbol");
        bytes memory a = answer;
        assembly ("memory-safe") {
            return(add(a, 32), mload(a))
        }
    }
}

/// The underlyings of `smartcontracts/vectors/factory/public_wrap_config.json` (PWR-0016, public wraps plan B5), each
/// deployed at its fixed address so the config bytes (which hold the underlying) are the same on every fixture:
/// `D` = 18, 6, 2, 0 with the symbol `USDC`; the symbol rule rows at `D` = 6 (valid, unreadable, over-long, another
/// offset word, a length word above 128, a byte outside `[A-Za-z0-9]`); PWR-0010's bound pair `D` = 34 and 35.
/// **UNAUDITED.**
abstract contract PublicWrapConfigRows is Test {
    string internal constant CONFIG_KAT = "../vectors/factory/public_wrap_config.json";
    uint256 internal constant UNDERLYINGS = 12;

    function _at(uint256 i) internal pure returns (address) {
        return address(uint160(0x5caa0c0f1600 + i));
    }

    /// Underlying `i`: its case name and decimals; deployed at `_at(i)` by `_deployUnderlyings`.
    function _case(uint256 i) internal pure returns (string memory name, uint8 big) {
        string[12] memory n = [
            "usdc-18",
            "usdc-6",
            "usdc-2",
            "usdc-0",
            "symbol-valid",
            "symbol-unreadable",
            "symbol-over-long",
            "symbol-offset-0x40",
            "symbol-length-129",
            "symbol-byte-outside",
            "bound-34",
            "bound-35"
        ];
        uint8[12] memory d = [18, 6, 2, 0, 6, 6, 6, 6, 6, 6, 34, 35];
        return (n[i], d[i]);
    }

    function _str(bytes memory a) private pure returns (bytes memory) {
        return abi.encode(string(a));
    }

    function _deployUnderlyings() internal {
        for (uint256 i; i < 4; ++i) {
            (, uint8 big) = _case(i);
            deployCodeTo("Mocks.sol:MockERC20", abi.encode("USD", "USDC", big), _at(i));
        }
        bytes[6] memory answers = [
            _str("AbC123"),
            bytes(""),
            _str("ABCDEFGHIJKL"),
            abi.encodePacked(uint256(0x40), uint256(4), bytes32("USDC")),
            abi.encodePacked(uint256(0x20), uint256(129), bytes32("USDC")),
            _str("AB-C")
        ];
        for (uint256 i; i < 6; ++i) {
            deployCodeTo("PublicWrapConfigRows.sol:SymbolAnswer", abi.encode(uint8(6), answers[i], i == 1), _at(4 + i));
        }
        deployCodeTo("Mocks.sol:MockERC20", abi.encode("T", "T", uint8(34)), _at(10));
        deployCodeTo("Mocks.sol:MockERC20", abi.encode("T", "T", uint8(35)), _at(11));
    }

    /// `_checkHook` as an external call, so a test can expect its refusal (the control).
    function checkHookExt(address hook, uint8 kind, uint256 flip) external returns (uint256) {
        return _checkHook(hook, kind, flip);
    }

    /// The vector's rows of `kind` (3 or 5) whose bytes the release's `publicWrapConfig` must give: returns the number
    /// of rows checked; `flip` names a row whose expected bytes are changed by one byte first (the control).
    function _checkHook(address hook, uint8 kind, uint256 flip) internal returns (uint256 n) {
        string memory j = vm.readFile(CONFIG_KAT);
        for (uint256 i;; ++i) {
            string memory r = string.concat(".rows[", vm.toString(i), "]");
            if (!vm.keyExistsJson(j, r)) break;
            if (vm.parseJsonUint(j, string.concat(r, ".kind")) != kind) continue;
            address u = vm.parseJsonAddress(j, string.concat(r, ".underlying"));
            uint8 d = uint8(vm.parseJsonUint(j, string.concat(r, ".d")));
            bytes memory want = vm.parseJsonBytes(j, string.concat(r, ".initArgs"));
            if (n == flip && want.length > 0) want[want.length - 1] ^= 0x01;
            (bool ok, bytes memory got) =
                hook.staticcall(abi.encodeWithSignature("publicWrapConfig(address,uint8)", u, d));
            require(ok, "publicWrapConfig reverted");
            if (keccak256(abi.decode(got, (bytes))) != keccak256(want)) {
                revert(string.concat("row ", vm.toString(i), " differs from public_wrap_config.json"));
            }
            ++n;
        }
    }
}

/// The vector check for a release's hook from any fixture: deploys the underlyings at their fixed addresses, then
/// compares every row of `kind` with `hook`'s `publicWrapConfig` (PWR-0016).
contract PublicWrapConfigCheck is PublicWrapConfigRows {
    function run(address hook, uint8 kind) external returns (uint256) {
        _deployUnderlyings();
        return _checkHook(hook, kind, type(uint256).max);
    }
}
