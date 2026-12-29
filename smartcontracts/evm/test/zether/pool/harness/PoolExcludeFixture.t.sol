// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {IOpenFactory} from "../../../../src/factory/IOpenFactory.sol";
import {IFactoryToken} from "../../../../src/factory/IFactoryToken.sol";
import {GovernanceBits} from "../../../../src/governance/GovernanceBits.sol";
import {MetaTxLib} from "../../../../src/common/MetaTxLib.sol";
import {NormalZetherToken} from "../../../../src/zether/NormalZetherToken.sol";
import {IZetherPool} from "../../../../src/zether/pool/IZetherPool.sol";
import {PoseidonBls} from "../../../../src/zether/pool/PoseidonBls.sol";
import {ZetherPoolTypes} from "../../../../src/zether/pool/ZetherPoolTypes.sol";
import {ZetherPoolLib} from "../../../../src/zether/pool/ZetherPoolLib.sol";
import {IUARegistry} from "../../../../src/ua/IUARegistry.sol";
import {EnvKit} from "../../../helpers/EnvKit.sol";
import {nid} from "../../../helpers/Ids.sol";
import {PoolWithdrawBase} from "./PoolWithdrawFixture.t.sol";

/// @notice zether-pool L2 Task 24 (the L2 plan's controller call 27): the scenario the `CHAIN_DERIVED` rows are made for,
///         shared by the fixture writer below and `PoolExclude.t.sol`. `PoolWithdrawBase`'s scenario, then two kind-10
///         tokens (`CUSTOM` with `V`, `CREATOR`, `CHAIN_DERIVED`, the regulated controls of `_wtokenWith`): X with bit 5
///         `FREEZE` and three public deposits of the owner's notes (`ρ = 0xC0`, `0xC1`, `0xC2`), Y without bits 5, 6 and 10 and one
///         (`ρ = 0xD0`). The withdraw rows (key 6) withdraw 600 `PUBLIC` to `RCPT_REG`, fee 5 to `RELAYER`: row 0 note 0
///         against the association root of the three labels, row 1 note 1 against the root with position 0 excluded
///         (leaf 0); the ragequit row (key 17) is note 0's. The proofs are the pool crate's
///         (`smartcontracts/vectors/zether-pool/exclude-entries.json`, `exclude-ragequit-entries.json`). UNAUDITED.
abstract contract PoolExcludeBase is PoolWithdrawBase {
    uint256 constant EX_ROWS = 2;

    address xtok;
    address ytok;

    function _excludeScenario() internal {
        _scenario();
        xtok = _xtoken(true);
        for (uint256 i; i < 3; ++i) {
            _deposit(xtok, 0xC0 + i);
        }
        ytok = _xtoken(false);
        _deposit(ytok, 0xD0);
    }

    /// Kind 10 as `_wtokenWith(10, …)` under `CREATOR` and `CHAIN_DERIVED`, bit 5 `FREEZE` as `freeze` says.
    function _xtoken(bool freeze) internal returns (address t) {
        IFactoryToken.ZetherPoolConfig memory z = _zp(1);
        (z.ragequitMode, z.associationMode) = (1, 1);
        z.denominations = new uint64[](1);
        z.denominations[0] = V;
        IFactoryToken.TokenConfig memory c = _pcfg(10, false, z);
        c.lockedFeatures = 0;
        c.admin = nid(address(0x0A11));
        c.grantDelay = 1 days;
        c.features |= REG;
        // without `FREEZE`, without `RECORD` and `FORCE` too (`RECORD` needs `FREEZE`, `FORCE` needs `RECORD`) and no
        // compliance holder (its bit is `RECORD`)
        if (!freeze) {
            c.features &= ~((uint256(1) << GovernanceBits.FREEZE)
                    | (uint256(1) << GovernanceBits.RECORD)
                    | (uint256(1) << GovernanceBits.FORCE));
        }
        (c.roles.issuer, c.roles.compliance) = (nid(issuer), freeze ? nid(compliance) : bytes32(0));
        c.reg.termsHash = keccak256("terms");
        t = factory.createToken(IOpenFactory.TokenKind(10), _release(10, SET_OK), abi.encode(c), bytes32(++saltN));
        NormalZetherToken(t).mint(dAddr, 100 * V * SCALE, EnvKit.codeUidOf(t));
    }

    string constant EX_FIX = "/../vectors/zether-pool/exclude-fixture.json";
    string constant EXCLUDES = "/../vectors/zether-pool/exclude-entries.json";
    string constant EXRQ_FIX = "/../vectors/zether-pool/exclude-ragequit-fixture.json";
    string constant EXRQS = "/../vectors/zether-pool/exclude-ragequit-entries.json";

    function _labels(bool excludeFirst) internal view returns (string memory) {
        return string.concat(
            "[",
            excludeFirst ? "null" : _q(vm.toString(_labelOf(xtok, 0))),
            ", ",
            _q(vm.toString(_labelOf(xtok, 1))),
            ", ",
            _q(vm.toString(_labelOf(xtok, 2))),
            "]"
        );
    }

    /// Withdraw row `i` (0 or 1): note `i` of X, the association tree as the row says.
    function _exFixtureRow(uint256 i) internal view returns (string memory r) {
        (, bytes32 uid) = _separator(xtok);
        r = string.concat(
            "{",
            _kv("name", _q(i == 0 ? "assoc_note0" : "assoc_note1_after")),
            ", ",
            _kv("seed", vm.toString(210 + i)),
            ", ",
            _kv("circuitId", "6"),
            ", ",
            _kv("token", _q(vm.toString(xtok))),
            ", ",
            _kv("chainUid", _q(vm.toString(uid))),
            ", ",
            _kv("chainId", vm.toString(block.chainid)),
            ", ",
            _kv("poolId", _q(vm.toString(bytes32(IZetherPool(xtok).poolId())))),
            ", "
        );
        r = string.concat(
            r,
            _kv("index", vm.toString(i)),
            ", ",
            _kv("label", _q(vm.toString(_labelOf(xtok, uint64(i))))),
            ", ",
            _kv("v", vm.toString(V)),
            ", ",
            _kv("rho", vm.toString(0xC0 + i)),
            ", ",
            _kv("leg", vm.toString(ZetherPoolTypes.LEG_PUBLIC)),
            ", ",
            _kv("recipient", _q(vm.toString(MetaTxLib.pad(RCPT_REG)))),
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
            _kv("leaves", _leaves(xtok)),
            ", ",
            _kv("aspLabels", _labels(i == 1)),
            ", ",
            _kv("aspIndex", vm.toString(i)),
            "}"
        );
    }

    /// The ragequit row: X's note 0 (`CREATOR`, key 17).
    function _exRqRow() internal view returns (string memory r) {
        (, bytes32 uid) = _separator(xtok);
        r = string.concat(
            "{",
            _kv("name", _q("rq_excluded")),
            ", ",
            _kv("seed", "220"),
            ", ",
            _kv("circuitId", "17"),
            ", ",
            _kv("token", _q(vm.toString(xtok))),
            ", ",
            _kv("chainUid", _q(vm.toString(uid))),
            ", ",
            _kv("chainId", vm.toString(block.chainid)),
            ", "
        );
        r = string.concat(
            r,
            _kv("poolId", _q(vm.toString(bytes32(IZetherPool(xtok).poolId())))),
            ", ",
            _kv("leafIndex", "0"),
            ", ",
            _kv("label", _q(vm.toString(_labelOf(xtok, 0)))),
            ", ",
            _kv("amount", vm.toString(V)),
            ", ",
            _kv("rho", vm.toString(uint256(0xC0))),
            ", ",
            _kv("validUntilBlock", vm.toString(VUB)),
            "}"
        );
    }

    function _exWrite(string memory rows, string memory file, string memory env) internal {
        string memory out = string.concat(
            "{\n  ",
            _kv(
                "comment",
                _q(
                    "Written by test/zether/pool/harness/PoolExcludeFixture.t.sol (EXCLUDE_FIXTURE=1), do not edit: the state of each CHAIN_DERIVED row (L2 plan controller call 27). Test keys only. UNAUDITED."
                )
            ),
            ",\n  ",
            _kv("rows", string.concat("[\n    ", rows, "\n  ]")),
            "\n}\n"
        );
        if (vm.envOr(env, false)) {
            vm.writeFile(_path(file), out);
        } else {
            assertEq(out, vm.readFile(_path(file)), "the fixture is current (EXCLUDE_FIXTURE=1 rewrites it)");
        }
    }

    /// The association leaves of `t` as a reader takes them from `poolDeposits` pages of `page`: `hash2(ASSOC, label, 0)`,
    /// or 0 where the record says `excluded`.
    function _leavesOf(address t, uint32 page) internal view returns (uint256[] memory leaves) {
        uint256 n = IZetherPool(t).poolDepositCount();
        leaves = new uint256[](n);
        for (uint32 from; from < n; from += page) {
            (bytes32[] memory labels, ZetherPoolTypes.ZetherPoolDepositRecord[] memory recs) =
                IZetherPool(t).poolDeposits(from, page);
            for (uint256 i; i < labels.length; ++i) {
                assertEq(recs[i].depositIndex, from + i, "the record's position");
                leaves[from + i] = recs[i].excluded ? 0 : PoseidonBls.hash2(PoseidonBls.ASSOC, uint256(labels[i]), 0);
            }
        }
    }

    /// The siblings of position `i` and the root of `leaves` (depth 32, empty subtrees `zero(h)`).
    function _tree(uint256[] memory leaves, uint256 i) internal pure returns (bytes32[32] memory sib, bytes32 root) {
        uint256[] memory level = leaves;
        for (uint256 h; h < 32; ++h) {
            uint256 j = (i >> h) ^ 1;
            sib[h] = bytes32(j < level.length ? level[j] : PoseidonBls.zero(h));
            uint256[] memory up = new uint256[]((level.length + 1) / 2);
            for (uint256 k; k < up.length; ++k) {
                uint256 r = 2 * k + 1 < level.length ? level[2 * k + 1] : PoseidonBls.zero(h);
                up[k] = PoseidonBls.hash2(PoseidonBls.NODE, level[2 * k], r);
            }
            level = up;
        }
        root = bytes32(level.length == 0 ? PoseidonBls.zero(32) : level[0]);
    }

    // ------------------------------------------------------------------ the rows (Task 24; Task 26's pages read them too)

    string exRows;
    string rqRows;

    /// The proved rows of this scenario: `exclude-entries.json`, `exclude-ragequit-entries.json`.
    function _exLoad() internal {
        exRows = vm.readFile(_path(EXCLUDES));
        rqRows = vm.readFile(_path(EXRQS));
    }

    function _w(uint256 i) internal view returns (ZetherPoolTypes.ZetherPoolWithdraw memory w) {
        string memory k = string.concat(".rows[", vm.toString(i), "]");
        assertEq(vm.parseJsonAddress(exRows, string.concat(k, ".token")), xtok, "the row's token is this scenario's");
        w.chainUid = vm.parseJsonBytes32(exRows, string.concat(k, ".w.chainUid"));
        w.root = vm.parseJsonBytes32(exRows, string.concat(k, ".w.root"));
        w.aspRoot = vm.parseJsonBytes32(exRows, string.concat(k, ".w.aspRoot"));
        w.nullifier = vm.parseJsonBytes32(exRows, string.concat(k, ".w.nullifier"));
        w.changeLeaf = vm.parseJsonBytes32(exRows, string.concat(k, ".w.changeLeaf"));
        w.leg = uint8(vm.parseJsonUint(exRows, string.concat(k, ".w.leg")));
        w.recipient = vm.parseJsonBytes32(exRows, string.concat(k, ".w.recipient"));
        w.amount = uint64(vm.parseJsonUint(exRows, string.concat(k, ".w.amount")));
        w.relayer = vm.parseJsonBytes32(exRows, string.concat(k, ".w.relayer"));
        w.fee = uint64(vm.parseJsonUint(exRows, string.concat(k, ".w.fee")));
        w.validUntilBlock = uint64(vm.parseJsonUint(exRows, string.concat(k, ".w.validUntilBlock")));
        assertEq(w.recipient, MetaTxLib.pad(RCPT_REG));
    }

    function _withdraw(uint256 i, ZetherPoolTypes.ZetherPoolWithdraw memory w) internal {
        ZetherPoolTypes.ZetherPoolDelivery memory none;
        ZetherPoolTypes.ZetherPoolAuditorLink memory nolink;
        bytes memory proof = vm.parseJsonBytes(exRows, string.concat(".rows[", vm.toString(i), "].proof"));
        IZetherPool(xtok).mtxPoolWithdraw(w, none, nolink, proof);
    }

    function _withdrawExpect(uint256 i, ZetherPoolTypes.ZetherPoolWithdraw memory w, bytes memory err) internal {
        ZetherPoolTypes.ZetherPoolDelivery memory none;
        ZetherPoolTypes.ZetherPoolAuditorLink memory nolink;
        bytes memory proof = vm.parseJsonBytes(exRows, string.concat(".rows[", vm.toString(i), "].proof"));
        vm.expectRevert(err);
        IZetherPool(xtok).mtxPoolWithdraw(w, none, nolink, proof);
    }

    function _ragequit() internal {
        bytes32 label = vm.parseJsonBytes32(rqRows, ".rows[0].label");
        assertEq(label, _labelOf(xtok, 0), "the row's label");
        bytes32 nf = vm.parseJsonBytes32(rqRows, ".rows[0].nullifier");
        bytes memory proof = vm.parseJsonBytes(rqRows, ".rows[0].proof");
        (bytes32 sep, bytes32 uid) = _separator(xtok);
        (bytes32 sh,) = th.ragequitStatement(ZetherPoolLib.Typed(sep, uid), label, 0, V, nf, VUB);
        bytes32 signed = th.ragequitSigned(sep, sh, proof);
        (uint8 v, bytes32 r, bytes32 s) =
            vm.sign(DK, reg.uaAuthDigest(dep, ZetherPoolTypes.PURPOSE_ZETHER_POOL, signed));
        IUARegistry.UASig memory auth;
        auth.signature = abi.encodePacked(r, s, v);
        IZetherPool(xtok).mtxPoolRagequit(label, 0, V, nf, VUB, proof, auth);
    }
}

/// @notice Writes `exclude-fixture.json` and `exclude-ragequit-fixture.json` with `EXCLUDE_FIXTURE=1`, else checks them
///         (the L2 plan's controller call 27). Two steps, from `smartcontracts/evm` (each in `scripts/capped`): 1.
///         `EXCLUDE_FIXTURE=1 forge test --match-path test/zether/pool/harness/PoolExcludeFixture.t.sol`; 2.
///         `zether-pool-vectors excludes write` and `zether-pool-vectors exclude-ragequits write` (the proofs). UNAUDITED.
contract PoolExcludeFixtureTest is PoolExcludeBase {
    function setUp() public {
        _excludeScenario();
    }

    function test_writeExcludeFixture() public {
        string memory rows;
        for (uint256 i; i < EX_ROWS; ++i) {
            rows = string.concat(rows, i == 0 ? "" : ",\n    ", _exFixtureRow(i));
        }
        _exWrite(rows, EX_FIX, "EXCLUDE_FIXTURE");
        _exWrite(_exRqRow(), EXRQ_FIX, "EXCLUDE_FIXTURE");
    }
}
