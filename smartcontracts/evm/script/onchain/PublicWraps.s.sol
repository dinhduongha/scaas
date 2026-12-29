// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {IOpenFactory} from "../../src/factory/IOpenFactory.sol";
import {IWrappedToken} from "../../src/metatx/IWrappedToken.sol";
import {IZetherToken} from "../../src/zether/IZetherToken.sol";
import {MockERC20} from "../../test/helpers/Mocks.sol";
import {PublicWrapsE2E} from "../PublicWrapsE2E.s.sol";

/// @notice The on-chain run's group `publicwraps` (CTR-TOK-0032, PWR-0003 … PWR-0010), kind 3, on the deploy's factory and
///         kind 3 release: `PublicWrapsE2E.wraps()`'s path unchanged (test 13's reference creation of a 0-decimal ERC-20,
///         one place; the d = 0 and d = 2 public wraps of a 6-decimal ERC-20 by two `createPublicWraps` calls; on the d = 2
///         wrap: wrap, shield, roll-over, a hidden pool deposit, a stranger's `rescue(U)` moving 0, the note's `PUBLIC`
///         withdraw, the rest unshielded, `unwrap` in full), then the third place (d = 6) of the 6-decimal ERC-20 and
///         `publicWraps(U)` read back. The negatives (by `eth_call` on the final state, `coverage.py neg`): a call that
///         creates nothing (`PublicWrapsComplete`, the 0-decimal ERC-20 after its one place and the 6-decimal one after its
///         three), a code-less underlying (`DecimalsUnreadable`, bubbled from the release's `publicWrapConfig`), a public
///         wrap as the underlying (`UnderlyingConfidential`), kind 5 on a factory with no kind 5 release (`VersionUnknown`).
///         Writes `deployments/onchain-<net>-publicwraps.json` (address -> label). Needs --ffi, `PRIVATE_KEY` (the sender),
///         `NET`. Test chains only. UNAUDITED contracts.
contract PublicWrapsGroup is PublicWrapsE2E {
    string internal bookJson;
    string internal netName;

    function _negFile() internal view returns (string memory) {
        return string.concat("deployments/onchain-", netName, "-publicwraps-neg.txt");
    }

    /// `OnchainBase._negData`'s line: from to data expected what.
    function _neg(address to, bytes memory data, bytes memory expected, string memory what) internal {
        vm.writeLine(
            _negFile(),
            string.concat(
                vm.toString(me), " ", vm.toString(to), " ", vm.toString(data), " ", vm.toString(expected), " ", what
            )
        );
    }

    function _book(address a, string memory label) internal {
        bookJson = vm.serializeString("publicwraps-book", vm.toString(a), label);
    }

    function _create(address u, IOpenFactory.PublicWrapKind k) internal pure returns (bytes memory) {
        return abi.encodeCall(IOpenFactory.createPublicWraps, (u, k));
    }

    function group() external {
        uint256 pk = vm.envUint("PRIVATE_KEY");
        (me, pk_) = (vm.addr(pk), pk);
        netName = vm.envOr("NET", string("local"));
        if (vm.exists(_negFile())) vm.removeFile(_negFile());
        _load();
        _book(address(fac), "OpenFactory");
        _poolProofsInit(cli);
        vm.startBroadcast(pk);
        _register();
        MockERC20 ref = new MockERC20("USD", "USDC", 0);
        address[3] memory r = fac.createPublicWraps{gas: ONE_CREATION}(address(ref), IOpenFactory.PublicWrapKind.ZETHER);
        require(r[0] != address(0) && r[1] == address(0) && r[2] == address(0), "test 13: one place");
        _book(r[0], "WrappedZetherToken");
        address pw = _wrapOfD2();
        _poolPath(pw);
        address[3] memory s = fac.createPublicWraps{gas: ONE_CREATION}(und, IOpenFactory.PublicWrapKind.ZETHER);
        vm.stopBroadcast();
        _poolProofsDone();
        address[6] memory v = fac.publicWraps(und); // the Zether places, then the PQZ ones
        require(v[0] == s[0] && v[1] == pw && v[2] == s[2] && s[2] != address(0), "publicWraps(U): d = 0, 2, 6");
        require(v[3] == address(0) && v[4] == address(0) && v[5] == address(0), "publicWraps(U): no PQZ place");
        for (uint256 i; i < 3; ++i) {
            _book(s[i], "WrappedZetherToken");
        }
        _negatives(address(ref), pw);
        vm.writeJson(bookJson, string.concat("deployments/onchain-", netName, "-publicwraps.json"));
    }

    function _negatives(address ref, address pw) internal {
        IOpenFactory.PublicWrapKind z = IOpenFactory.PublicWrapKind.ZETHER;
        bytes memory complete = abi.encodeWithSelector(IOpenFactory.PublicWrapsComplete.selector);
        _neg(
            address(fac), _create(ref, z), complete, "createPublicWraps(USDC) after its one place (PublicWrapsComplete)"
        );
        _neg(address(fac), _create(und, z), complete, "createPublicWraps(eUSD) after d = 0, 2, 6 (PublicWrapsComplete)");
        address eoa = vm.addr(STRANGER_PK);
        _neg(
            address(fac),
            _create(eoa, z),
            abi.encodeWithSelector(IWrappedToken.DecimalsUnreadable.selector, eoa),
            "createPublicWraps of a code-less underlying (DecimalsUnreadable)"
        );
        _neg(
            address(fac),
            _create(pw, z),
            abi.encodeWithSelector(IZetherToken.UnderlyingConfidential.selector, pw),
            "createPublicWraps of a public wrap (UnderlyingConfidential)"
        );
        _neg(
            address(fac),
            _create(ref, IOpenFactory.PublicWrapKind.PQZ),
            abi.encodeWithSelector(IOpenFactory.VersionUnknown.selector, IOpenFactory.TokenKind.WRAPPED_PQZ, uint64(0)),
            "createPublicWraps(PQZ) with no kind 5 release (VersionUnknown)"
        );
    }
}
