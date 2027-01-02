// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.20;

import {console} from "forge-std/Script.sol";
import {OpenFactory} from "../src/factory/OpenFactory.sol";
import {SmartKeyAccountFactory} from "../src/account/SmartKeyAccountFactory.sol";
import {DeployBase} from "./DeployBase.sol";

/// forge script script/Deploy.s.sol --rpc-url $RPC --broadcast --slow --code-size-limit 65536 --sender <địa chỉ deployer = vm.addr(PRIVATE_KEY)>
/// env: PRIVATE_KEY (deployer; registrar mặc định), REGISTRAR (tuỳ chọn),
///      DEMO_SUPPLY (tuỳ chọn; 0 = không tạo token demo), DEMO_HOLDER (tuỳ chọn, nhận một nửa),
///      DEPLOY_SALT (tuỳ chọn; mặc định keccak256("scaas.deploy.v1"); chạy lại trên cùng chain cần salt mới),
///      CHAIN_UID (chainUid của chain-uids.json, NET-ALL-0022; tuỳ chọn; phải bằng từ dẫn xuất từ hash block 0 của RPC và
///      chain id, mặc định chính từ đó; hash block 0 thô bị từ chối).
///      DEPLOY_ZETHER (tuỳ chọn, true/false; mọi chain trừ Hedera; cần cờ forge trong deploy.sh, docs/networks/evm.md).
///      DEPLOY_WRAPPED (optional, true/false): the `WRAPPED` release too (GD-12). DEPLOY_REGULATED (optional, true/false):
///      the regulated releases (`_deployRegulated`: kinds 8 and 9, enabled; plan T28) and the canonical ComplianceRegistry
///      (`_deployComplianceRegistry`, plan T33) with COMPLIANCE_ADMIN (a UA id, bytes32, required; native or derived, round 3r) and the chain's router.
///      FACTORY_ADMIN_NEXT (optional bytes32, round 3r): the run ends with the factory's transferAdmin(next, chainUid); next accepts by
///      its own signed mtxAcceptAdmin (JSON factory_admin, factory_pending_admin). CHAIN_CODE_LIMIT (optional, default
///      65,536, EIP-7954): the chain's declared code limit; a release above it is refused by name before anything is sent
///      (CTR-GOV-0019, GD-4); the SCaaS testnet after the next reset: 131,072 (`maxCodeSize` `0x20000`). RELEASE_GAS_GATE
///      (optional, testnet / public; Q4 of CTR-MTX-0030): the release gas gate, `DeployBase._publicGate`. DEPLOY_PQCHAT
///      (optional, true/false; plan 3c T92): `PqChat` on the generic path (class 3, kind 0), its linked library
///      `PqChatLib` and its body modules, and one instance when NOTICE_PERIOD is 0 (`_deployPqChat`; JSON
///      `pqchat_record_lib`, `pqchat_topics`, `pqchat_tree`, `pqchat_tree_views`, `pqchat_tree_members`,
///      `pqchat_implementation`, `pqchat_instance`). DEPLOY_PQVAULT (optional, true/false; PqVault plan V7): `PqVault` on the generic
///      path (class 4, kind 0, no body module) and one instance when NOTICE_PERIOD is 0 (`_deployPqVault`; JSON
///      `pqvault_implementation`, `pqvault_instance`). SECOND_AUDITOR_BOTH_MAX_PAYEES (optional, default 4; SAU-0022): the
///      most payees a transfer with both auditors takes on the PQZ releases of this run, 1, 2, 4 or 8, else refused before
///      anything is sent (JSON `second_auditor_both_max_payees`; `ReleaseCaps.s.sol` checks it on a token after). DEPLOY_NAME (a chain not in chain-uids.json: `<name>-testnet` |
///      `<name>-mainnet`, NET-EVM-0013; refused before anything is sent when missing).
/// Ghi `deployments/<key>.json` (NET-EVM-0013: the chain's key, its header first; token factory, implementations, the DEX
/// implementation, the SmartKeyAccount factory, `chain_uid`, the demo tokens) để seed client (`blockchain.token`) và config
/// node; a DEX is a clone from `OpenFactory.createDex` (CTR-DEX-0024). The v1 line (`OpenFactoryV1`, `MetaToken`, `MetaTxDex`, `SCaaSDexV1`) is in
/// `legacy/p5/` (P5).
contract Deploy is DeployBase {
    function run() external {
        uint256 pk = vm.envUint("PRIVATE_KEY");
        address deployer = vm.addr(pk);
        address registrar = vm.envOr("REGISTRAR", deployer);
        uint256 demoSupply = vm.envOr("DEMO_SUPPLY", uint256(0));
        address demoHolder = vm.envOr("DEMO_HOLDER", deployer);

        // a Hedera chain's deploy is script/hedera/DeployHedera.s.sol (NET-HED-0004): its book is the chain's <key>.json
        require(
            block.chainid < 295 || block.chainid > 298,
            "Hedera (295-298): script/hedera/DeployHedera.s.sol (NET-HED-04)"
        );
        _setup();
        string memory book = _bookPath(uid, ".json"); // the key now: DEPLOY_NAME_REQUIRED before anything is sent
        // NET-ALL-0025 (C18): the kind gate sits where each kind is created (DeployBase), before the broadcast is sent
        vm.startBroadcast(pk);
        SmartKeyAccountFactory accounts = new SmartKeyAccountFactory{salt: salt}(uid);
        _gate(address(accounts));
        accountFactory = address(accounts); // the directory's entry (round 3r, spec §13.10)
        OpenFactory tokens = _deployTokenFactory(registrar, registrar == deployer, accounts.IMPLEMENTATION(), false);
        if (demoSupply != 0 && registrar == deployer) _demoTokens(tokens, demoSupply, deployer, demoHolder);
        vm.stopBroadcast();

        string memory k = "deploy";
        vm.serializeAddress(k, "smart_key_account_factory", address(accounts));
        string memory out = vm.serializeAddress(k, "smart_key_account_implementation", accounts.IMPLEMENTATION());
        vm.createDir("./deployments", true);
        _writeBook(uid, book, out);
        _writeReleases();
        console.log(out);
    }

    /// The PQZ continuation (pqz-pool L2 Task 27, PWR-0016 "A fresh deployment"): `forge script script/Deploy.s.sol --sig
    /// 'continuePqz()'` with PRIVATE_KEY (the factory's admin) and TOKEN_FACTORY (the book's `token_factory`): each PQZ kind
    /// the factory's catalogue lacks, or holds with another SECOND_AUDITOR_BOTH_MAX_PAYEES only (SAU-0022: then the kind's next
    /// version, the older ones untouched; `ReleaseCaps.s.sol` `run(address)` after it), under the publish-order guard; kind 5 once a proven PQZ key is on the line. The book is
    /// not rewritten: the run prints the JSON of what it published. Broadcast with `--slow --skip-simulation`: forge's replay
    /// has no PQZ precompile and no stub of it (`PqzChainWords`); each transaction's gas is then the node's own estimate.
    /// On a chain whose base fee is 0, `--with-gas-price 1gwei --priority-gas-price 1gwei` too (script/onchain/fee.sh says why).
    function continuePqz() external {
        uint256 pk = vm.envUint("PRIVATE_KEY");
        OpenFactory f = OpenFactory(vm.envAddress("TOKEN_FACTORY"));
        _setup();
        require(f.chainUid() == uid, "TOKEN_FACTORY: not a factory of this chain");
        vm.startBroadcast(pk);
        _continuePqz(f);
        vm.stopBroadcast();
        console.log(vm.serializeBytes32("deploy", "chain_uid", uid));
        console.log(releasesJson); // each release's row, its payee cap among them
    }
}
