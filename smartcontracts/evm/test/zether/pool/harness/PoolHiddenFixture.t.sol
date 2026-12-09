// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {IOpenFactory} from "../../../../src/factory/IOpenFactory.sol";
import {IFactoryToken} from "../../../../src/factory/IFactoryToken.sol";
import {MetaTxLib} from "../../../../src/common/MetaTxLib.sol";
import {NormalZetherToken} from "../../../../src/zether/NormalZetherToken.sol";
import {ZetherTypes} from "../../../../src/zether/ZetherTypes.sol";
import {IZetherPool} from "../../../../src/zether/pool/IZetherPool.sol";
import {EnvKit} from "../../../helpers/EnvKit.sol";
import {PoolWithdrawBase} from "./PoolWithdrawFixture.t.sol";

/// @notice zether-pool L2 Task 22 (the L2 plan's controller call 25): the scenario the entry-bound hidden-amount withdraw
///         rows are made for, shared by the fixture writer below and `PoolWithdrawHidden.t.sol`. `PoolWithdrawBase`'s
///         scenario, then four kind-2 tokens (`CUSTOM` with `V`, `ALL`, `LINEAGE`), each with public deposits of the
///         owner's notes (`ρ = 0xB0 + 0x10·token + i`): H0 `FULL` / `BUNDLE` (three notes), H1 `NONE` / `COMPACT` (one),
///         H2 `OPTIONAL` / `BUNDLE` (two), H3 `OPTIONAL` / `COMPACT` with the auditor link (one, circuit 9). The rows
///         (`_hcase`) withdraw 600 hidden to alice (a registered Zether UA), fee 5 to `RELAYER`; the auditor copy as the
///         row says; row 5 the credit over another value (`sigmaValue`), row 6 a credit under a key that is not the
///         recipient's (the token's auditor key, `otherKey`). The proofs are the pool crate's
///         (`smartcontracts/vectors/zether-pool/hidden-entries.json`). UNAUDITED.
abstract contract PoolHiddenBase is PoolWithdrawBase {
    uint256 constant HROWS = 7;
    uint64 constant W = 600;

    address[4] htok;

    struct HCase {
        string name;
        uint8 tokenIx;
        uint32 index;
        bool copy;
        string forge;
    }

    function _hiddenScenario() internal {
        _scenario();
        htok[0] = _htoken(1, 0, false);
        htok[1] = _htoken(0, 1, false);
        htok[2] = _htoken(2, 0, false);
        htok[3] = _htoken(2, 1, true);
        uint8[4] memory notes = [3, 1, 2, 1];
        for (uint256 t; t < 4; ++t) {
            for (uint256 i; i < notes[t]; ++i) {
                _deposit(htok[t], _rho(t, i));
            }
        }
    }

    /// Kind 2, `CUSTOM` with `V`, auditor mode `aMode` (a key unless `NONE`), disclosure mode `dMode`, the link as `link`.
    function _htoken(uint8 aMode, uint8 dMode, bool link) internal returns (address t) {
        IFactoryToken.ZetherPoolConfig memory z = _zp(1);
        z.auditorLink = link;
        z.denominations = new uint64[](1);
        z.denominations[0] = V;
        IFactoryToken.TokenConfig memory c = _pcfg(2, aMode != 0, z);
        (c.conf.auditorMode, c.conf.disclosureMode) = (aMode, dMode);
        t = factory.createToken(IOpenFactory.TokenKind(2), _release(2, SET_OK), abi.encode(c), bytes32(++saltN));
        NormalZetherToken(t).mint(dAddr, 100 * V * SCALE, EnvKit.codeUidOf(t));
    }

    function _rho(uint256 t, uint256 i) internal pure returns (uint256) {
        return 0xB0 + 0x10 * t + i;
    }

    function _hcase(uint256 i) internal pure returns (HCase memory c) {
        if (i == 0) c = HCase("full_copy", 0, 0, true, "");
        if (i == 1) c = HCase("none_compact", 1, 0, false, "");
        if (i == 2) c = HCase("optional_with", 2, 0, true, "");
        if (i == 3) c = HCase("optional_without", 2, 1, false, "");
        if (i == 4) c = HCase("linked", 3, 0, true, "");
        if (i == 5) c = HCase("value_mismatch", 0, 1, true, '{"sigmaValue": 7}');
        if (i == 6) c = HCase("other_key", 0, 2, true, '{"otherKey": true}');
    }

    function _aliceKey() internal view returns (bytes memory) {
        return reg.keyOf(ZetherTypes.UA.unwrap(alice.ua));
    }

    string constant HFIX = "/../vectors/zether-pool/hidden-fixture.json";
    string constant HIDDENS = "/../vectors/zether-pool/hidden-entries.json";

    /// Row `i` of the fixture: the chain words, the pool constant, the note, the hidden withdraw's fields, the recipient's
    /// key `yRcpt` (row 6: the token's auditor key), the token's auditor key and epoch, `creditCopy`, the forgery.
    function _hfixtureRow(uint256 i) internal view returns (string memory r) {
        HCase memory c = _hcase(i);
        address t = htok[c.tokenIx];
        (, bytes32 uid) = _separator(t);
        (uint32 epoch,,,,) = NormalZetherToken(t).auditorState();
        bytes memory ya = NormalZetherToken(t).auditorKey();
        r = string.concat(
            "{",
            _kv("name", _q(c.name)),
            ", ",
            _kv("seed", vm.toString(160 + i)),
            ", ",
            _kv("circuitId", c.tokenIx == 3 ? "9" : "8"),
            ", ",
            _kv("token", _q(vm.toString(t))),
            ", ",
            _kv("chainUid", _q(vm.toString(uid))),
            ", ",
            _kv("chainId", vm.toString(block.chainid)),
            ", ",
            _kv("poolId", _q(vm.toString(bytes32(IZetherPool(t).poolId())))),
            ", "
        );
        r = string.concat(
            r,
            _kv("index", vm.toString(c.index)),
            ", ",
            _kv("label", _q(vm.toString(_labelOf(t, c.index)))),
            ", ",
            _kv("v", vm.toString(V)),
            ", ",
            _kv("rho", vm.toString(_rho(c.tokenIx, c.index))),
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
            _kv("deliveryHash", _q(vm.toString(bytes32(0)))),
            ", ",
            _kv("yRcpt", _q(vm.toString(i == 6 ? ya : _aliceKey()))),
            ya.length == 0 ? "" : string.concat(", ", _kv("yA", _q(vm.toString(ya)))),
            ", ",
            _kv("keyEpoch", vm.toString(epoch)),
            ", ",
            _kv("creditCopy", c.copy ? "true" : "false"),
            bytes(c.forge).length == 0 ? "" : string.concat(", ", _kv("forge", c.forge)),
            ", ",
            _kv("leaves", _leaves(t)),
            "}"
        );
    }
}

/// @notice Writes `hidden-fixture.json` with `HIDDEN_FIXTURE=1`, else checks it (the L2 plan's controller call 25). Two
///         steps, from `smartcontracts/evm` (each in `scripts/capped`): 1. `HIDDEN_FIXTURE=1 forge test --match-path
///         test/zether/pool/harness/PoolHiddenFixture.t.sol`; 2. `zether-pool-vectors hiddens write` (the proofs;
///         `hidden-entries.json`). UNAUDITED.
contract PoolHiddenFixtureTest is PoolHiddenBase {
    function setUp() public {
        _hiddenScenario();
    }

    function test_writeHiddenFixture() public {
        string memory rows;
        for (uint256 i; i < HROWS; ++i) {
            rows = string.concat(rows, i == 0 ? "" : ",\n    ", _hfixtureRow(i));
        }
        string memory out = string.concat(
            "{\n  ",
            _kv(
                "comment",
                _q(
                    "Written by test/zether/pool/harness/PoolHiddenFixture.t.sol (HIDDEN_FIXTURE=1), do not edit: the state of each hidden-amount withdraw row (L2 plan controller call 25). Test keys only. UNAUDITED."
                )
            ),
            ",\n  ",
            _kv("rows", string.concat("[\n    ", rows, "\n  ]")),
            "\n}\n"
        );
        if (vm.envOr("HIDDEN_FIXTURE", false)) {
            vm.writeFile(_path(HFIX), out);
        } else {
            assertEq(out, vm.readFile(_path(HFIX)), "hidden-fixture.json is current (HIDDEN_FIXTURE=1 rewrites it)");
        }
    }
}
