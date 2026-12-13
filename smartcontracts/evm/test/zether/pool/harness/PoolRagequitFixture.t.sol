// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {IZetherPool} from "../../../../src/zether/pool/IZetherPool.sol";
import {PoolWithdrawBase} from "./PoolWithdrawFixture.t.sol";

/// @notice zether-pool L2 Task 20 (the L2 plan's controller call 22): the ragequit rows, made over `PoolWithdrawBase`'s
///         scenario (the same tokens and deposits, so the same addresses). Each row names a note of the pool crate's test
///         owner by its token, leaf index, label (the public deposit's nonce), value and secret `ρ`; the proof is the pool
///         crate's (`smartcontracts/vectors/zether-pool/ragequit-entries.json`). UNAUDITED.
abstract contract PoolRagequitBase is PoolWithdrawBase {
    uint256 constant RQ_ROWS = 6;

    struct RqCase {
        string name;
        uint8 tokenIx;
        uint32 leafIndex;
        uint64 labelNonce;
        uint64 amount;
        uint256 rho;
    }

    /// The rows: 0 W0's first note (`LINEAGE`, key 16); 1 the change note of withdraw row 0 (leaf 4, value 1,000 − 600 −
    /// 5, `ρ′ = ρ + 0x100` as the pool crate's withdraw rows); 2 W0's second note (the hidden-source row: its record is
    /// set to source 1 by the test); 3 W1's note (`CREATOR`, key 17); 4 W2's first note (kind 10); 5 a note never
    /// inserted (`ρ = 0x99`) claimed at W0's leaf 0.
    function _rq(uint256 i) internal pure returns (RqCase memory c) {
        (c.amount, c.rho) = (V, 0x70);
        if (i == 0) c.name = "public_lineage";
        if (i == 1) (c.name, c.leafIndex, c.amount, c.rho) = ("change_note", 4, 395, 0x170);
        if (i == 2) (c.name, c.leafIndex, c.labelNonce, c.rho) = ("hidden_source", 1, 1, 0x71);
        if (i == 3) (c.name, c.tokenIx, c.rho) = ("creator", 1, 0x80);
        if (i == 4) (c.name, c.tokenIx, c.rho) = ("reg_public", 2, 0x90);
        if (i == 5) (c.name, c.rho) = ("foreign_leaf", 0x99);
    }

    string constant RQ_FIX = "/../vectors/zether-pool/ragequit-fixture.json";
    string constant RAGEQUITS = "/../vectors/zether-pool/ragequit-entries.json";

    function _rqFixtureRow(uint256 i) internal view returns (string memory r) {
        RqCase memory c = _rq(i);
        address t = wtok[c.tokenIx];
        (, bytes32 uid) = _separator(t);
        r = string.concat(
            "{",
            _kv("name", _q(c.name)),
            ", ",
            _kv("seed", vm.toString(140 + i)),
            ", ",
            _kv("circuitId", vm.toString(c.tokenIx == 1 ? 17 : 16)),
            ", ",
            _kv("token", _q(vm.toString(t))),
            ", ",
            _kv("chainUid", _q(vm.toString(uid))),
            ", ",
            _kv("chainId", vm.toString(block.chainid)),
            ", "
        );
        r = string.concat(
            r,
            _kv("poolId", _q(vm.toString(bytes32(IZetherPool(t).poolId())))),
            ", ",
            _kv("leafIndex", vm.toString(c.leafIndex)),
            ", ",
            _kv("label", _q(vm.toString(_labelOf(t, c.labelNonce)))),
            ", ",
            _kv("amount", vm.toString(c.amount)),
            ", ",
            _kv("rho", vm.toString(c.rho)),
            ", ",
            _kv("validUntilBlock", vm.toString(VUB)),
            "}"
        );
    }
}

/// @notice Writes `ragequit-fixture.json` with `RAGEQUIT_FIXTURE=1`, else checks it (the L2 plan's controller call 22).
///         Two steps, from `smartcontracts/evm` (each in `scripts/capped`): 1. `RAGEQUIT_FIXTURE=1 forge test
///         --match-path test/zether/pool/harness/PoolRagequitFixture.t.sol`; 2. `zether-pool-vectors ragequits write`
///         (the proofs; `ragequit-entries.json`). UNAUDITED.
contract PoolRagequitFixtureTest is PoolRagequitBase {
    function setUp() public {
        _scenario();
    }

    function test_writeRagequitFixture() public {
        string memory rows;
        for (uint256 i; i < RQ_ROWS; ++i) {
            rows = string.concat(rows, i == 0 ? "" : ",\n    ", _rqFixtureRow(i));
        }
        string memory out = string.concat(
            "{\n  ",
            _kv(
                "comment",
                _q(
                    "Written by test/zether/pool/harness/PoolRagequitFixture.t.sol (RAGEQUIT_FIXTURE=1), do not edit: the state of each ragequit row (L2 plan controller call 22). Test keys only. UNAUDITED."
                )
            ),
            ",\n  ",
            _kv("rows", string.concat("[\n    ", rows, "\n  ]")),
            "\n}\n"
        );
        if (vm.envOr("RAGEQUIT_FIXTURE", false)) {
            vm.writeFile(_path(RQ_FIX), out);
        } else {
            assertEq(
                out, vm.readFile(_path(RQ_FIX)), "ragequit-fixture.json is current (RAGEQUIT_FIXTURE=1 rewrites it)"
            );
        }
    }
}
