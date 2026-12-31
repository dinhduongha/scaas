// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {IFactoryToken} from "../../src/factory/IFactoryToken.sol";
import {ISCaaSDex} from "../../src/dex/ISCaaSDex.sol";
import {IPqChat} from "../../src/pqchat/IPqChat.sol";

/// Owner 2026-11-12, Fable recheck 2 P3-7 (NODE-JOB-0026): `smartcontracts/vectors/factory/create_config.json` pins a creation's
/// named config against the contracts' own structs: its `initArgs` is `abi.encode` of `IFactoryToken.TokenConfig` /
/// `ISCaaSDex.DexConfig` built here, `initHash` its keccak, and every named field of `config` equals the struct's field of that
/// name. A field added, removed, retyped or moved in Solidity fails here (or does not compile) until the vector is rewritten:
/// `WRITE_CREATE_CONFIG_KAT=true forge test --match-path test/factory/CreateConfigKat.t.sol`. Read by `scaas-node` and
/// `clientkeys`. **UNAUDITED.**
contract CreateConfigKatTest is Test {
    string constant KAT = "../vectors/factory/create_config.json";

    function _token() internal pure returns (IFactoryToken.TokenConfig memory c) {
        (c.name, c.symbol, c.decimals, c.features, c.lockedFeatures) = ("Named", "NMD", 6, 1, 2);
        c.admin = _w(0xad);
        c.roles.minter = _w(0x01);
        c.roles.rateAdmin = _w(0x02);
        c.roles.guardian = _w(0x03);
        c.roles.issuer = _w(0x04);
        c.roles.compliance = _w(0x05);
        c.roles.burner = _w(0x06); // round 3zb (CTR-GOV-0029): the sixth seat
        (c.initialSupply, c.initialHolder) = (1000, _a(0x40));
        c.legs = new IFactoryToken.Leg[](2);
        c.legs[0] = IFactoryToken.Leg(_a(0x11), 1, 2);
        c.legs[1] = IFactoryToken.Leg(_a(0x12), 3, 4);
        c.rate = IFactoryToken.RateConfig(172_800, 1000);
        c.conf.auditorKey = hex"0102";
        (c.conf.shieldScale, c.conf.maxShielded, c.conf.confidentialFee) = (10, 1_000_000, 5);
        (c.conf.disclosureMode, c.conf.auditorMode, c.conf.minDecoyFee) = (1, 2, 6);
        (c.conf.pqzVerifyMode, c.conf.pqzVerifierUA, c.conf.pqzVerifierFixed) = (1, _w(0x99), true);
        (c.conf.proofStore, c.conf.verifierFee, c.conf.verifierFeeMax) = (1, 7, 9);
        (c.conf.pqzOwnKey, c.conf.pqzOpening) = (true, true); // the three-key model (CTR-PQZ-0037)
        c.conf.pqzProofCarry = 1; // CTR-PQZ-0082 (an encoding row: `init` refuses it beside `LOG`)
        // PQP-0001, ZAP-0001: both pool fields, every field non-zero and distinct, so a swapped or dropped field shows
        uint64[] memory pd = new uint64[](2);
        (pd[0], pd[1]) = (100, 1000);
        c.conf.pqzPool = IFactoryToken.PqzPoolConfig(1, 2, 3, 1, 2, _w(0xa5), true, pd, 11);
        uint64[] memory zd = new uint64[](2);
        (zd[0], zd[1]) = (300, 3000);
        c.conf.zetherPool = IFactoryToken.ZetherPoolConfig(2, zd, 2, true, 1, _w(0xb6), 1);
        (c.grantDelay, c.rescueTo, c.maxSupply) = (3600, _a(0x5e), 5000);
        c.maxWrapSupply = 4000; // round 3zc (CTR-GOV-0030): after `maxSupply`
        c.reg = IFactoryToken.RegulatedParams(_a(0xc0), 3, 4, _w(0x7e), _w(0x7a));
    }

    function _dex() internal pure returns (ISCaaSDex.DexConfig memory d) {
        // CTR-DEX-0032 (fix2-dex): `features` (bit 29 CLOSED_MARKETS) and `lockedFeatures` set and lockable at creation
        d = ISCaaSDex.DexConfig(_w(0xad), 1000, _a(0x7e), true, 3600, _a(0x5e), uint256(1) << 29, uint256(1) << 12);
    }

    function _w(uint8 b) internal pure returns (bytes32) {
        return bytes32(type(uint256).max / 255 * b);
    }

    function _a(uint8 b) internal pure returns (address) {
        return address(uint160(type(uint160).max / 255 * b));
    }

    function test_createConfigKat() public {
        bytes memory t = abi.encode(_token());
        bytes memory d = abi.encode(_dex());
        if (vm.envOr("WRITE_CREATE_CONFIG_KAT", false)) {
            vm.writeJson(string.concat('"', vm.toString(t), '"'), KAT, ".token.initArgs");
            vm.writeJson(string.concat('"', vm.toString(keccak256(t)), '"'), KAT, ".token.initHash");
            vm.writeJson(string.concat('"', vm.toString(d), '"'), KAT, ".dex.initArgs");
            vm.writeJson(string.concat('"', vm.toString(keccak256(d)), '"'), KAT, ".dex.initHash");
        }
        string memory j = vm.readFile(KAT);
        assertEq(vm.parseJsonBytes(j, ".token.initArgs"), t, "token initArgs");
        assertEq(vm.parseJsonBytes32(j, ".token.initHash"), keccak256(t), "token initHash");
        assertEq(vm.parseJsonBytes(j, ".dex.initArgs"), d, "dex initArgs");
        assertEq(vm.parseJsonBytes32(j, ".dex.initHash"), keccak256(d), "dex initHash");
        _namedToken(j, _token());
        _namedDex(j, _dex());
    }

    /// Owner 2026-11-12 (`mtxCreateInstance`, both forms): the `instance` row is a generic creation of `PqChat` by `creator`; its
    /// `initCall` is the class's catalogued initializer of the named `config` (`IPqChat.initialize(owner, sigStore)`, the
    /// default `sigStore` 2 `sstore2`, CTR-CHAT-0023), the bytes a job sends as `init_call` or the node builds from `config`;
    /// `initHash` its keccak.
    function test_instanceInitCallKat() public {
        bytes32 creator = _w(0xc1);
        bytes memory c = abi.encodeCall(IPqChat.initialize, (creator, 2));
        if (vm.envOr("WRITE_CREATE_CONFIG_KAT", false)) {
            vm.writeJson(string.concat('{"owner":"', vm.toString(creator), '","sigStore":2}'), KAT, ".instance.config");
            vm.writeJson(string.concat('"', vm.toString(c), '"'), KAT, ".instance.initCall");
            vm.writeJson(string.concat('"', vm.toString(keccak256(c)), '"'), KAT, ".instance.initHash");
        }
        string memory j = vm.readFile(KAT);
        assertEq(vm.parseJsonUint(j, ".instance.contractClass"), 3, "class: PqChat (D22)");
        assertEq(vm.parseJsonUint(j, ".instance.kind"), 0, "kind");
        assertEq(vm.parseJsonBytes32(j, ".instance.creator"), creator, "creator");
        assertEq(vm.parseJsonBytes32(j, ".instance.config.owner"), creator, "config.owner");
        assertEq(vm.parseJsonUint(j, ".instance.config.sigStore"), 2, "config.sigStore: sstore2 (CTR-CHAT-23)");
        assertEq(vm.parseJsonKeys(j, ".instance.config").length, 2, "config: owner and sigStore");
        assertEq(vm.parseJsonBytes(j, ".instance.initCall"), c, "initCall");
        assertEq(vm.parseJsonBytes32(j, ".instance.initHash"), keccak256(c), "initHash");
    }

    /// The vector's named `config` is the struct, field by field, by the struct's own field names.
    function _namedToken(string memory j, IFactoryToken.TokenConfig memory c) internal view {
        string memory p = ".token.config.";
        assertEq(vm.parseJsonString(j, string.concat(p, "name")), c.name);
        assertEq(vm.parseJsonString(j, string.concat(p, "symbol")), c.symbol);
        assertEq(vm.parseJsonUint(j, string.concat(p, "decimals")), c.decimals);
        assertEq(vm.parseJsonUint(j, string.concat(p, "features")), c.features);
        assertEq(vm.parseJsonUint(j, string.concat(p, "lockedFeatures")), c.lockedFeatures);
        assertEq(vm.parseJsonBytes32(j, string.concat(p, "admin")), c.admin);
        assertEq(vm.parseJsonBytes32(j, string.concat(p, "roles.minter")), c.roles.minter);
        assertEq(vm.parseJsonBytes32(j, string.concat(p, "roles.rateAdmin")), c.roles.rateAdmin);
        assertEq(vm.parseJsonBytes32(j, string.concat(p, "roles.guardian")), c.roles.guardian);
        assertEq(vm.parseJsonBytes32(j, string.concat(p, "roles.issuer")), c.roles.issuer);
        assertEq(vm.parseJsonBytes32(j, string.concat(p, "roles.compliance")), c.roles.compliance);
        assertEq(vm.parseJsonBytes32(j, string.concat(p, "roles.burner")), c.roles.burner);
        assertEq(vm.parseJsonUint(j, string.concat(p, "initialSupply")), c.initialSupply);
        assertEq(vm.parseJsonAddress(j, string.concat(p, "initialHolder")), c.initialHolder);
        for (uint256 i; i < c.legs.length; ++i) {
            string memory l = string.concat(p, "legs[", vm.toString(i), "].");
            assertEq(vm.parseJsonAddress(j, string.concat(l, "underlying")), c.legs[i].underlying);
            assertEq(vm.parseJsonUint(j, string.concat(l, "num")), c.legs[i].num);
            assertEq(vm.parseJsonUint(j, string.concat(l, "den")), c.legs[i].den);
        }
        assertFalse(vm.keyExistsJson(j, string.concat(p, "legs[", vm.toString(c.legs.length), "]")), "no extra leg");
        assertEq(vm.parseJsonUint(j, string.concat(p, "rate.rateDelay")), c.rate.rateDelay);
        assertEq(vm.parseJsonUint(j, string.concat(p, "rate.maxRateStepBps")), c.rate.maxRateStepBps);
        assertEq(vm.parseJsonBytes(j, string.concat(p, "conf.auditorKey")), c.conf.auditorKey);
        assertEq(vm.parseJsonUint(j, string.concat(p, "conf.shieldScale")), c.conf.shieldScale);
        assertEq(vm.parseJsonUint(j, string.concat(p, "conf.maxShielded")), c.conf.maxShielded);
        assertEq(vm.parseJsonUint(j, string.concat(p, "conf.confidentialFee")), c.conf.confidentialFee);
        assertEq(vm.parseJsonUint(j, string.concat(p, "conf.disclosureMode")), c.conf.disclosureMode);
        assertEq(vm.parseJsonUint(j, string.concat(p, "conf.auditorMode")), c.conf.auditorMode);
        assertEq(vm.parseJsonUint(j, string.concat(p, "conf.minDecoyFee")), c.conf.minDecoyFee);
        assertEq(vm.parseJsonUint(j, string.concat(p, "conf.pqzVerifyMode")), c.conf.pqzVerifyMode);
        assertEq(vm.parseJsonBytes32(j, string.concat(p, "conf.pqzVerifierUA")), c.conf.pqzVerifierUA);
        assertEq(vm.parseJsonBool(j, string.concat(p, "conf.pqzVerifierFixed")), c.conf.pqzVerifierFixed);
        assertEq(vm.parseJsonUint(j, string.concat(p, "conf.proofStore")), c.conf.proofStore);
        assertEq(vm.parseJsonUint(j, string.concat(p, "conf.verifierFee")), c.conf.verifierFee);
        assertEq(vm.parseJsonUint(j, string.concat(p, "conf.verifierFeeMax")), c.conf.verifierFeeMax);
        assertEq(vm.parseJsonBool(j, string.concat(p, "conf.pqzOwnKey")), c.conf.pqzOwnKey);
        assertEq(vm.parseJsonBool(j, string.concat(p, "conf.pqzOpening")), c.conf.pqzOpening);
        assertEq(vm.parseJsonUint(j, string.concat(p, "conf.pqzProofCarry")), c.conf.pqzProofCarry);
        _namedPools(j, string.concat(p, "conf."), c.conf);
        assertEq(vm.parseJsonUint(j, string.concat(p, "grantDelay")), c.grantDelay);
        assertEq(vm.parseJsonAddress(j, string.concat(p, "rescueTo")), c.rescueTo);
        assertEq(vm.parseJsonUint(j, string.concat(p, "maxSupply")), c.maxSupply);
        assertEq(vm.parseJsonUint(j, string.concat(p, "maxWrapSupply")), c.maxWrapSupply);
        assertEq(vm.parseJsonAddress(j, string.concat(p, "reg.complianceRegistry")), c.reg.complianceRegistry);
        assertEq(vm.parseJsonUint(j, string.concat(p, "reg.requiredFlags")), c.reg.requiredFlags);
        assertEq(vm.parseJsonUint(j, string.concat(p, "reg.deniedFlags")), c.reg.deniedFlags);
        assertEq(vm.parseJsonBytes32(j, string.concat(p, "reg.termsHash")), c.reg.termsHash);
        assertEq(vm.parseJsonBytes32(j, string.concat(p, "reg.taxRecipient")), c.reg.taxRecipient);
    }

    /// PQP-0001, ZAP-0001: `conf.pqzPool` and `conf.zetherPool`, each field by its name; no other key in either object.
    function _namedPools(string memory j, string memory p, IFactoryToken.ConfidentialConfig memory c) internal view {
        string memory q = string.concat(p, "pqzPool.");
        assertEq(vm.parseJsonUint(j, string.concat(q, "mode")), c.pqzPool.mode);
        assertEq(vm.parseJsonUint(j, string.concat(q, "hashMatrix")), c.pqzPool.hashMatrix);
        assertEq(vm.parseJsonUint(j, string.concat(q, "hashKind")), c.pqzPool.hashKind);
        assertEq(vm.parseJsonUint(j, string.concat(q, "ragequitMode")), c.pqzPool.ragequitMode);
        assertEq(vm.parseJsonUint(j, string.concat(q, "associationMode")), c.pqzPool.associationMode);
        assertEq(vm.parseJsonBytes32(j, string.concat(q, "aspUA")), c.pqzPool.aspUA);
        assertEq(vm.parseJsonBool(j, string.concat(q, "auditorLink")), c.pqzPool.auditorLink);
        _denoms(j, string.concat(q, "denominations"), c.pqzPool.denominations);
        assertEq(vm.parseJsonUint(j, string.concat(q, "maxFee")), c.pqzPool.maxFee);
        assertEq(vm.parseJsonKeys(j, string.concat(p, "pqzPool")).length, 9, "pqzPool: nine fields");
        q = string.concat(p, "zetherPool.");
        assertEq(vm.parseJsonUint(j, string.concat(q, "mode")), c.zetherPool.mode);
        _denoms(j, string.concat(q, "denominations"), c.zetherPool.denominations);
        assertEq(vm.parseJsonUint(j, string.concat(q, "ragequitMode")), c.zetherPool.ragequitMode);
        assertEq(vm.parseJsonBool(j, string.concat(q, "auditorLink")), c.zetherPool.auditorLink);
        assertEq(vm.parseJsonUint(j, string.concat(q, "associationMode")), c.zetherPool.associationMode);
        assertEq(vm.parseJsonBytes32(j, string.concat(q, "aspUA")), c.zetherPool.aspUA);
        assertEq(vm.parseJsonUint(j, string.concat(q, "depositProofSystem")), c.zetherPool.depositProofSystem);
        assertEq(vm.parseJsonKeys(j, string.concat(p, "zetherPool")).length, 7, "zetherPool: seven fields");
    }

    function _denoms(string memory j, string memory key, uint64[] memory d) internal pure {
        uint256[] memory v = vm.parseJsonUintArray(j, key);
        assertEq(v.length, d.length, key);
        for (uint256 i; i < d.length; ++i) {
            assertEq(v[i], d[i], key);
        }
    }

    function _namedDex(string memory j, ISCaaSDex.DexConfig memory d) internal view {
        string memory p = ".dex.config.";
        assertEq(vm.parseJsonBytes32(j, string.concat(p, "admin")), d.admin);
        assertEq(vm.parseJsonUint(j, string.concat(p, "relayerSharePpm")), d.relayerSharePpm);
        assertEq(vm.parseJsonAddress(j, string.concat(p, "treasury")), d.treasury);
        assertEq(vm.parseJsonBool(j, string.concat(p, "listedOnly")), d.listedOnly);
        assertEq(vm.parseJsonUint(j, string.concat(p, "grantDelay")), d.grantDelay);
        assertEq(vm.parseJsonAddress(j, string.concat(p, "rescueTo")), d.rescueTo);
        assertEq(vm.parseJsonUint(j, string.concat(p, "features")), d.features);
        assertEq(vm.parseJsonUint(j, string.concat(p, "lockedFeatures")), d.lockedFeatures);
    }
}
