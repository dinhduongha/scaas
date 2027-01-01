// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.20;

import {Script, console} from "forge-std/Script.sol";
import {ChainEnvCode} from "../src/factory/ChainEnvCode.sol";
import {IFactoryToken} from "../src/factory/IFactoryToken.sol";
import {IOpenFactory} from "../src/factory/IOpenFactory.sol";
import {OpenFactory} from "../src/factory/OpenFactory.sol";
import {IPqzSecondAuditor} from "../src/pqz/IPqzSecondAuditor.sol";
import {secondAuditorBothMaxPayees} from "./KindModules.sol";

/// @notice SAU-0022, after a deploy (`deploy.sh evm` with DEPLOY_PQZ runs it; nothing is sent): a token of the newest release of each
///         PQZ kind, made on a fork of the chain as the factory makes one (the proxy of the catalogue's implementation with
///         the chain's env and the release's), answers `secondAuditorBothMaxPayees()` with the run's value
///         (`SECOND_AUDITOR_BOTH_MAX_PAYEES`, default 4) and the book names the same value. A difference fails the run.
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
            uint64 v = f.latestVersion(k);
            if (v == 0) {
                console.log(string.concat("release cap | kind ", vm.toString(ks[i]), " | no release"));
                continue;
            }
            ++n;
            uint256 got = IPqzSecondAuditor(_token(f, k, v)).secondAuditorBothMaxPayees();
            string memory at = string.concat("kind ", vm.toString(ks[i]), " version ", vm.toString(v));
            require(
                got == cap,
                string.concat("RELEASE_CAP: a token of ", at, " answers ", vm.toString(got), ", not ", vm.toString(cap))
            );
            console.log(string.concat("release cap | ", at, " | a token answers ", vm.toString(got)));
        }
        require(n != 0, "RELEASE_CAP: the factory holds no PQZ release");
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
