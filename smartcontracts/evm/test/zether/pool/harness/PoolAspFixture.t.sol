// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {IFactoryToken} from "../../../../src/factory/IFactoryToken.sol";
import {MetaTxLib} from "../../../../src/common/MetaTxLib.sol";
import {ZetherTypes} from "../../../../src/zether/ZetherTypes.sol";
import {IZetherPool} from "../../../../src/zether/pool/IZetherPool.sol";
import {ZetherPoolTypes} from "../../../../src/zether/pool/ZetherPoolTypes.sol";
import {PoolWithdrawBase} from "./PoolWithdrawFixture.t.sol";

/// @notice zether-pool L2 Task 23 (the L2 plan's controller call 26): the scenario the entry-bound `NAMED_ASP` withdraw row
///         is made for, shared by the fixture writer below and `PoolAsp.t.sol`. `PoolWithdrawBase`'s scenario, then one
///         kind-2 token A (`CUSTOM` with `V`, `LINEAGE`, `NAMED_ASP`, `aspUA` bob, a registered Zether UA) with two public deposits
///         of the owner's notes (`ρ = 0xA0`, `0xA1`). The row withdraws note 0 (600 `PUBLIC` to `RCPT`, fee 5 to
///         `RELAYER`) under key 2 against the ASP tree over `[OTHER_LABEL, label₀]` (the note's label at position 1);
///         the proof is the pool crate's (`smartcontracts/vectors/zether-pool/asp-entries.json`). UNAUDITED.
abstract contract PoolAspBase is PoolWithdrawBase {
    /// a label of another pool's deposit, the ASP tree's position 0
    bytes32 constant OTHER_LABEL = bytes32(uint256(0x07e1));

    address atok;
    bytes32 aspUA;

    function _aspScenario() internal {
        _scenario();
        aspUA = ZetherTypes.UA.unwrap(bob.ua);
        IFactoryToken.ZetherPoolConfig memory z = _zp(1);
        (z.associationMode, z.aspUA) = (2, aspUA);
        atok = _wtokenWith(2, z);
        _deposit(atok, 0xA0);
        _deposit(atok, 0xA1);
    }

    string constant AFIX = "/../vectors/zether-pool/asp-fixture.json";
    string constant ASPS = "/../vectors/zether-pool/asp-entries.json";

    /// The one row: the chain words, the pool constant, the note, the withdraw's fields, the note tree's leaves and the
    /// ASP's leaf list (`aspLabels`, positions 0, 1, ...) with the note's position `aspIndex`.
    function _afixtureRow() internal view returns (string memory r) {
        (, bytes32 uid) = _separator(atok);
        r = string.concat(
            "{",
            _kv("name", _q("asp_with")),
            ", ",
            _kv("seed", "200"),
            ", ",
            _kv("circuitId", "2"),
            ", ",
            _kv("token", _q(vm.toString(atok))),
            ", ",
            _kv("chainUid", _q(vm.toString(uid))),
            ", ",
            _kv("chainId", vm.toString(block.chainid)),
            ", ",
            _kv("poolId", _q(vm.toString(bytes32(IZetherPool(atok).poolId())))),
            ", "
        );
        r = string.concat(
            r,
            _kv("index", "0"),
            ", ",
            _kv("label", _q(vm.toString(_labelOf(atok, 0)))),
            ", ",
            _kv("v", vm.toString(V)),
            ", ",
            _kv("rho", vm.toString(uint256(0xA0))),
            ", ",
            _kv("leg", vm.toString(ZetherPoolTypes.LEG_PUBLIC)),
            ", ",
            _kv("recipient", _q(vm.toString(MetaTxLib.pad(RCPT)))),
            ", ",
            _kv("amount", "600"),
            ", "
        );
        r = string.concat(
            r,
            _kv("relayer", _q(vm.toString(MetaTxLib.pad(RELAYER)))),
            ", ",
            _kv("fee", "5"),
            ", ",
            _kv("validUntilBlock", vm.toString(VUB)),
            ", ",
            _kv("deliveryHash", _q(vm.toString(bytes32(0)))),
            ", ",
            _kv("leaves", _leaves(atok)),
            ", ",
            _kv(
                "aspLabels",
                string.concat("[", _q(vm.toString(OTHER_LABEL)), ", ", _q(vm.toString(_labelOf(atok, 0))), "]")
            ),
            ", ",
            _kv("aspIndex", "1"),
            "}"
        );
    }
}

/// @notice Writes `asp-fixture.json` with `ASP_FIXTURE=1`, else checks it (the L2 plan's controller call 26). Two steps,
///         from `smartcontracts/evm` (each in `scripts/capped`): 1. `ASP_FIXTURE=1 forge test --match-path
///         test/zether/pool/harness/PoolAspFixture.t.sol`; 2. `zether-pool-vectors asps write` (the proof;
///         `asp-entries.json`). UNAUDITED.
contract PoolAspFixtureTest is PoolAspBase {
    function setUp() public {
        _aspScenario();
    }

    function test_writeAspFixture() public {
        string memory out = string.concat(
            "{\n  ",
            _kv(
                "comment",
                _q(
                    "Written by test/zether/pool/harness/PoolAspFixture.t.sol (ASP_FIXTURE=1), do not edit: the state of the NAMED_ASP withdraw row (L2 plan controller call 26). Test keys only. UNAUDITED."
                )
            ),
            ",\n  ",
            _kv("rows", string.concat("[\n    ", _afixtureRow(), "\n  ]")),
            "\n}\n"
        );
        if (vm.envOr("ASP_FIXTURE", false)) {
            vm.writeFile(_path(AFIX), out);
        } else {
            assertEq(out, vm.readFile(_path(AFIX)), "asp-fixture.json is current (ASP_FIXTURE=1 rewrites it)");
        }
    }
}
