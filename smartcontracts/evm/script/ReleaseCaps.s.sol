// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.20;

import {Script, console} from "forge-std/Script.sol";
import {ChainEnvCode} from "../src/factory/ChainEnvCode.sol";
import {IFactoryToken} from "../src/factory/IFactoryToken.sol";
import {IOpenFactory} from "../src/factory/IOpenFactory.sol";
import {OpenFactory} from "../src/factory/OpenFactory.sol";
import {IPqzSecondAuditor} from "../src/pqz/IPqzSecondAuditor.sol";
import {secondAuditorBothMaxPayees} from "./KindModules.sol";

/// @notice SAU-0022, after a deploy (`deploy.sh evm` with DEPLOY_PQZ runs it; nothing is sent): per PQZ kind a token of the newest
///         live release with the run's value (the rule `continuePqz()` publishes by), made on a fork of the chain as the factory makes one (the proxy of the catalogue's implementation with
///         the chain's env and the release's), answers `secondAuditorBothMaxPayees()` with the run's value
///         (`SECOND_AUDITOR_BOTH_MAX_PAYEES`, default 4) and the book names the same value. No such release fails the run; a
///         newer one with another value is named.
///           forge script script/ReleaseCaps.s.sol --rpc-url <rpc> --sig 'run(string)' deployments/<key>.json
///           forge script script/ReleaseCaps.s.sol --rpc-url <rpc> --sig 'run(address)' <factory>   (after `continuePqz()`)
contract ReleaseCaps is Script {
    function run(string calldata book) external {
        string memory j = vm.readFile(book);
        uint256 cap = secondAuditorBothMaxPayees();
        require(
            vm.parseJsonUint(j, ".second_auditor_both_max_payees") == cap,
            "RELEASE_CAP_BOOK: the book names another secondAuditorBothMaxPayees"
        );
        check(OpenFactory(vm.parseJsonAddress(j, ".token_factory")), cap);
    }

    function run(address factory) external {
        check(OpenFactory(factory), secondAuditorBothMaxPayees());
    }

    function check(OpenFactory f, uint256 cap) public {
        uint8[4] memory ks = [4, 5, 12, 13];
        uint256 n;
        for (uint256 i; i < 4; ++i) {
            IOpenFactory.TokenKind k = IOpenFactory.TokenKind(ks[i]);
            uint64 newest = f.latestVersion(k);
            string memory at = string.concat("kind ", vm.toString(ks[i]));
            if (newest == 0) {
                console.log(string.concat("release cap | ", at, " | no release"));
                continue;
            }
            ++n;
            uint64 v = newest;
            while (v != 0 && (f.isTokenDeprecated(k, v) || _capOf(f, k, v) != cap)) --v;
            string memory last =
                string.concat("version ", vm.toString(newest), " answers ", vm.toString(_capOf(f, k, newest)));
            require(
                v != 0, string.concat("RELEASE_CAP: no live release of ", at, " answers ", vm.toString(cap), "; ", last)
            );
            console.log(
                string.concat(
                    "release cap | ", at, " version ", vm.toString(v), " | a token answers ", vm.toString(cap)
                )
            );
            if (v != newest) {
                console.log(string.concat("release cap | ", at, " | the newest, ", last, ": ", _newestUse(k)));
            }
        }
        require(n != 0, "RELEASE_CAP: the factory holds no PQZ release");
    }

    /// @dev Who gets the newest release: `createToken` names its version, `createPublicWraps` takes the newest.
    function _newestUse(IOpenFactory.TokenKind k) private pure returns (string memory) {
        return k == IOpenFactory.TokenKind.WRAPPED_PQZ
            ? "createPublicWraps makes its tokens from it; createToken names its version"
            : "createToken names its version";
    }

    function _capOf(OpenFactory f, IOpenFactory.TokenKind k, uint64 v) private returns (uint256) {
        return IPqzSecondAuditor(_token(f, k, v)).secondAuditorBothMaxPayees();
    }

    function _token(OpenFactory f, IOpenFactory.TokenKind k, uint64 v) private returns (address t) {
        IOpenFactory.Release memory r = f.releaseOf(k, v);
        IFactoryToken.Env memory e = f.tokenEnvOf(k, r.envVersion);
        bytes memory code = ChainEnvCode.initCode(
            r.implementation,
            ChainEnvCode.encode(
                IFactoryToken.ChainEnv(
                    f.chainUid(), e.registry, f.govRouter(), e.smartKeyAccountImpl, e.hedera, e.deps, e.params
                )
            )
        );
        assembly ("memory-safe") {
            t := create(0, add(code, 32), mload(code))
        }
        require(t.code.length != 0, "RELEASE_CAP: the token's creation failed");
    }
}
