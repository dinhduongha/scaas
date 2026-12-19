// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {IOpenFactory} from "../../../../src/factory/IOpenFactory.sol";
import {IFactoryToken} from "../../../../src/factory/IFactoryToken.sol";
import {MetaTxLib} from "../../../../src/common/MetaTxLib.sol";
import {NormalZetherToken} from "../../../../src/zether/NormalZetherToken.sol";
import {ZetherTypes} from "../../../../src/zether/ZetherTypes.sol";
import {IZetherPool} from "../../../../src/zether/pool/IZetherPool.sol";
import {ZetherPoolTypes} from "../../../../src/zether/pool/ZetherPoolTypes.sol";
import {EnvKit} from "../../../helpers/EnvKit.sol";
import {nid} from "../../../helpers/Ids.sol";
import {PoolHiddenBase} from "./PoolHiddenFixture.t.sol";

/// @notice zether-pool L2 Task 32 (ZAP-0048's integrated maximum and worst-case root scan): the scenario the key-15 rows
///         are made for, shared by the fixture writer below and `PoolWithdrawIntegrated.t.sol`. `PoolWithdrawBase`'s
///         scenario, then one kind-10 token I (`CUSTOM` with `V`, `CREATOR`, `CHAIN_DERIVED`, auditor `FULL`, `BUNDLE`,
///         the auditor link, the regulated controls) with 29 public deposits of the owner's notes (`ρ = 0x100 + i`): the
///         note and association windows full (30 roots, the empty one at slot 0), the last roots at slot 29, the last one
///         `_inWindow` reads. The rows (key 15) withdraw 600 hidden to alice (untouched on I: a first credit) with the
///         auditor copy, the link and a delivery record, fee 5 to `RELAYER`: row 0 note 0 against the roots at slot 29
///         (the whole tree), row 1 note 1 against those at slot 2 (the tree of the first two deposits). The proofs are
///         the pool crate's (`smartcontracts/vectors/zether-pool/integrated-entries.json`). UNAUDITED.
abstract contract PoolIntegratedBase is PoolHiddenBase {
    uint256 constant IROWS = 2;
    uint256 constant IDEPOSITS = 29;

    address itok;

    function _integratedScenario() internal {
        _scenario();
        itok = _itoken();
        for (uint256 i; i < IDEPOSITS; ++i) {
            _deposit(itok, 0x100 + i);
        }
    }

    /// Kind 10 as `PoolExcludeBase._xtoken(true)`, with the auditor key under `FULL` / `BUNDLE` and the link on.
    function _itoken() internal returns (address t) {
        IFactoryToken.ZetherPoolConfig memory z = _zp(1);
        (z.ragequitMode, z.associationMode, z.auditorLink) = (1, 1, true);
        z.denominations = new uint64[](1);
        z.denominations[0] = V;
        IFactoryToken.TokenConfig memory c = _pcfg(10, true, z);
        (c.conf.auditorMode, c.conf.disclosureMode) = (1, 0);
        c.lockedFeatures = 0;
        c.admin = nid(address(0x0A11));
        c.grantDelay = 1 days;
        c.features |= REG;
        (c.roles.issuer, c.roles.compliance) = (nid(issuer), nid(compliance));
        c.reg.termsHash = keccak256("terms");
        t = factory.createToken(IOpenFactory.TokenKind(10), _release(10, SET_OK), abi.encode(c), bytes32(++saltN));
        NormalZetherToken(t).mint(dAddr, 100 * V * SCALE, EnvKit.codeUidOf(t));
    }

    /// Row `i`'s tree: the first `n` deposits (row 0 all 29, row 1 two), so its roots sit at slot `n`.
    function _iprefix(uint256 i) internal pure returns (uint256) {
        return i == 0 ? IDEPOSITS : 2;
    }

    function _ileaves(uint256 n) internal view returns (string memory out) {
        bytes32[] memory l = IZetherPool(itok).poolLeaves(0, uint32(n));
        for (uint256 i; i < l.length; ++i) {
            out = string.concat(out, i == 0 ? "" : ", ", _q(vm.toString(l[i])));
        }
        out = string.concat("[", out, "]");
    }

    function _ilabels(uint256 n) internal view returns (string memory out) {
        for (uint256 i; i < n; ++i) {
            out = string.concat(out, i == 0 ? "" : ", ", _q(vm.toString(_labelOf(itok, uint64(i)))));
        }
        out = string.concat("[", out, "]");
    }

    string constant IFIX = "/../vectors/zether-pool/integrated-fixture.json";
    string constant INTEGRATED = "/../vectors/zether-pool/integrated-entries.json";

    /// Row `i` of the fixture: note `i` of I, its trees cut to `_iprefix(i)` deposits, the delivery's hash.
    function _ifixtureRow(uint256 i) internal view returns (string memory r) {
        (, bytes32 uid) = _separator(itok);
        (uint32 epoch,,,,) = NormalZetherToken(itok).auditorState();
        uint256 n = _iprefix(i);
        r = string.concat(
            "{",
            _kv("name", _q(i == 0 ? "integrated_last_slot" : "integrated_slot2")),
            ", ",
            _kv("seed", vm.toString(230 + i)),
            ", ",
            _kv("circuitId", "15"),
            ", ",
            _kv("token", _q(vm.toString(itok))),
            ", ",
            _kv("chainUid", _q(vm.toString(uid))),
            ", ",
            _kv("chainId", vm.toString(block.chainid)),
            ", ",
            _kv("poolId", _q(vm.toString(bytes32(IZetherPool(itok).poolId())))),
            ", "
        );
        r = string.concat(
            r,
            _kv("index", vm.toString(i)),
            ", ",
            _kv("label", _q(vm.toString(_labelOf(itok, uint64(i))))),
            ", ",
            _kv("v", vm.toString(V)),
            ", ",
            _kv("rho", vm.toString(0x100 + i)),
            ", ",
            _kv("leg", "0"),
            ", ",
            _kv("recipient", _q(vm.toString(ZetherTypes.UA.unwrap(alice.ua)))),
            ", ",
            _kv("amount", vm.toString(W)),
            ", ",
            _kv("relayer", _q(vm.toString(MetaTxLib.pad(RELAYER)))),
            ", "
        );
        r = string.concat(
            r,
            _kv("fee", "5"),
            ", ",
            _kv("validUntilBlock", vm.toString(VUB)),
            ", ",
            _kv("deliveryHash", _q(vm.toString(keccak256(abi.encode(_delivery(true)))))),
            ", ",
            _kv("yRcpt", _q(vm.toString(_aliceKey()))),
            ", ",
            _kv("yA", _q(vm.toString(NormalZetherToken(itok).auditorKey()))),
            ", ",
            _kv("keyEpoch", vm.toString(epoch)),
            ", ",
            _kv("creditCopy", "true"),
            ", "
        );
        r = string.concat(
            r,
            _kv("leaves", _ileaves(n)),
            ", ",
            _kv("aspLabels", _ilabels(n)),
            ", ",
            _kv("aspIndex", vm.toString(i)),
            "}"
        );
    }

    /// The proved rows of this scenario (`integrated-entries.json`), read through `PoolHiddenBase`'s row reader.
    function _iLoad() internal {
        hrows = vm.readFile(_path(INTEGRATED));
    }

    /// Row `i` on I: the link on, the delivery `_delivery(true)`.
    function _irow(uint256 i) internal view returns (HRow memory r) {
        r = _hrowAt(i, itok, true, _delivery(true));
    }
}

/// @notice Writes `integrated-fixture.json` with `INTEGRATED_FIXTURE=1`, else checks it. Two steps, from
///         `smartcontracts/evm` (each in `scripts/capped`): 1. `INTEGRATED_FIXTURE=1 forge test --match-path
///         test/zether/pool/harness/PoolIntegratedFixture.t.sol`; 2. `zether-pool-vectors integrated write` (the proofs;
///         `integrated-entries.json`). UNAUDITED.
contract PoolIntegratedFixtureTest is PoolIntegratedBase {
    function setUp() public {
        _integratedScenario();
    }

    function test_writeIntegratedFixture() public {
        string memory rows;
        for (uint256 i; i < IROWS; ++i) {
            rows = string.concat(rows, i == 0 ? "" : ",\n    ", _ifixtureRow(i));
        }
        string memory out = string.concat(
            "{\n  ",
            _kv(
                "comment",
                _q(
                    "Written by test/zether/pool/harness/PoolIntegratedFixture.t.sol (INTEGRATED_FIXTURE=1), do not edit: the state of each key-15 row (ZAP-0048's integrated maximum and worst-case root scan). Test keys only. UNAUDITED."
                )
            ),
            ",\n  ",
            _kv("rows", string.concat("[\n    ", rows, "\n  ]")),
            "\n}\n"
        );
        if (vm.envOr("INTEGRATED_FIXTURE", false)) {
            vm.writeFile(_path(IFIX), out);
        } else {
            assertEq(
                out, vm.readFile(_path(IFIX)), "integrated-fixture.json is current (INTEGRATED_FIXTURE=1 rewrites it)"
            );
        }
    }
}
