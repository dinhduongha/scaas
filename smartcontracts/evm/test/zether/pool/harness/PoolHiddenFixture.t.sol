// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {IOpenFactory} from "../../../../src/factory/IOpenFactory.sol";
import {IFactoryToken} from "../../../../src/factory/IFactoryToken.sol";
import {GovernanceBits} from "../../../../src/governance/GovernanceBits.sol";
import {IGovernance} from "../../../../src/governance/IGovernance.sol";
import {MetaTxLib} from "../../../../src/common/MetaTxLib.sol";
import {NormalZetherToken} from "../../../../src/zether/NormalZetherToken.sol";
import {ZetherTypes} from "../../../../src/zether/ZetherTypes.sol";
import {IZetherPool} from "../../../../src/zether/pool/IZetherPool.sol";
import {IZetherToken} from "../../../../src/zether/IZetherToken.sol";
import {ZetherPoolTypes} from "../../../../src/zether/pool/ZetherPoolTypes.sol";
import {EnvKit} from "../../../helpers/EnvKit.sol";
import {nid} from "../../../helpers/Ids.sol";
import {ZetherKeys} from "../../helpers/ZetherKeys.sol";
import {PoolWithdrawBase} from "./PoolWithdrawFixture.t.sol";

/// @notice zether-pool L2 Task 22 (the L2 plan's controller call 25): the scenario the entry-bound hidden-amount withdraw
///         rows are made for, shared by the fixture writer below and `PoolWithdrawHidden.t.sol`. `PoolWithdrawBase`'s
///         scenario, then four kind-2 tokens (`CUSTOM` with `V`, `ALL`, `LINEAGE`), each with public deposits of the
///         owner's notes (`ρ = 0xB0 + 0x10·token + i`): H0 `FULL` / `BUNDLE` (three notes), H1 `NONE` / `COMPACT` (one),
///         H2 `OPTIONAL` / `BUNDLE` (two), H3 `OPTIONAL` / `COMPACT` with the auditor link (one, circuit 9). The rows
///         (`_hcase`) withdraw 600 hidden to alice (a registered Zether UA), fee 5 to `RELAYER`; the auditor copy as the
///         row says; row 5 the credit over another value (`sigmaValue`), row 6 a credit under a key that is not the
///         recipient's (the token's auditor key, `otherKey`); row 7 without the copy on H4 (`_rotatedToken`), `OPTIONAL`
///         with its auditor key replaced once: the statement names epoch 1. The proofs are the pool crate's
///         (`smartcontracts/vectors/zether-pool/hidden-entries.json`). UNAUDITED.
abstract contract PoolHiddenBase is PoolWithdrawBase {
    uint256 constant HROWS = 8;
    uint64 constant W = 600;

    address[4] htok;
    /// H4 ([`_rotatedToken`]), of the suites that ask for it alone.
    address rtok;
    /// Kinds 3 and 11 (`_wrappedTokens`), of the rows with a second auditor alone (8 and 9).
    address[2] ktok;
    address[2] gtok;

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

    /// H4 after `_hiddenScenario`: `OPTIONAL` / `BUNDLE`, its auditor key replaced once (epoch 1), one deposit.
    function _rotatedToken() internal {
        IFactoryToken.ZetherPoolConfig memory z = _zp(1);
        z.denominations = new uint64[](1);
        z.denominations[0] = V;
        IFactoryToken.TokenConfig memory c = _pcfg(2, true, z);
        (c.conf.auditorMode, c.conf.disclosureMode) = (2, 0);
        c.features |= uint256(1) << GovernanceBits.AUDITOR;
        (c.admin, c.lockedFeatures) = (nid(address(this)), 0);
        rtok = factory.createToken(IOpenFactory.TokenKind(2), _release(2, SET_OK), abi.encode(c), bytes32(++saltN));
        bytes32 uid = EnvKit.codeUidOf(rtok);
        NormalZetherToken t = NormalZetherToken(rtok);
        t.mint(dAddr, 100 * V * SCALE, uid);
        IGovernance(rtok).grantRole(GovernanceBits.AUDITOR, nid(address(this)), uid);
        t.setAuditorKey(ZetherKeys.pub(0xB0D1E5, bls), 1, _auditorPop(t, 0xB0D1E5, 1), uid);
        _deposit(rtok, _rho(4, 0));
    }

    function _tokenOf(HCase memory c) internal view returns (address) {
        if (c.tokenIx > 6) return gtok[c.tokenIx - 7];
        return c.tokenIx > 4 ? ktok[c.tokenIx - 5] : c.tokenIx == 4 ? rtok : htok[c.tokenIx];
    }

    /// After every other token, for the gas rows alone: `OPTIONAL`, `BUNDLE` with the auditor link and `COMPACT` without it.
    function _gasTokens() internal {
        for (uint8 i; i < 2; ++i) {
            gtok[i] = _htoken(2, i, i == 0);
            _deposit(gtok[i], _rho(7 + i, 0));
        }
    }

    function _linked(HCase memory c) internal pure returns (bool) {
        return c.tokenIx == 3 || c.tokenIx == 7;
    }

    /// After every other token, so that no address moves: kinds 3 and 11, `FULL` / `BUNDLE`, one deposit each.
    function _wrappedTokens() internal {
        for (uint8 i; i < 2; ++i) {
            IFactoryToken.ZetherPoolConfig memory z = _zp(1);
            z.denominations = new uint64[](1);
            z.denominations[0] = V;
            IFactoryToken.TokenConfig memory c = _pcfg(i == 0 ? 3 : 11, true, z);
            (c.conf.auditorMode, c.conf.disclosureMode) = (1, 0);
            if (i == 1) {
                (c.admin, c.grantDelay) = (nid(address(0x0A11)), 1 days);
                c.features |= REG;
                (c.roles.issuer, c.roles.compliance) = (nid(issuer), nid(compliance));
                c.reg.termsHash = keccak256("terms");
            }
            ktok[i] = _made(i == 0 ? 3 : 11, c);
            _deposit(ktok[i], _rho(5 + i, 0));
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
        if (i == 7) c = HCase("optional_without_rotated", 4, 0, false, "");
        if (i == 8) c = HCase("wrapped", 5, 0, true, "");
        if (i == 9) c = HCase("wrapped_regulated", 6, 0, true, "");
        if (i == 10) c = HCase("bundle_linked", 7, 0, true, "");
        if (i == 11) c = HCase("compact_with", 8, 0, true, "");
    }

    function _aliceKey() internal view returns (bytes memory) {
        return reg.keyOf(ZetherTypes.UA.unwrap(alice.ua));
    }

    string constant HFIX = "/../vectors/zether-pool/hidden-fixture.json";
    string constant HIDDENS = "/../vectors/zether-pool/hidden-entries.json";
    /// Cases 10 and 11, whose gas the SDK's rows hold.
    string constant HGFIX = "/../vectors/zether-pool/hidden-gas-fixture.json";
    string constant HGASES = "/../vectors/zether-pool/hidden-gas-entries.json";

    /// Row `i` of the fixture: the chain words, the pool constant, the note, the hidden withdraw's fields, the recipient's
    /// key `yRcpt` (row 6: the token's auditor key), the token's auditor key and epoch, `creditCopy`, the forgery.
    function _hfixtureRow(uint256 i) internal view returns (string memory r) {
        HCase memory c = _hcase(i);
        address t = _tokenOf(c);
        (, bytes32 uid) = _separator(t);
        (uint32 epoch,,,,) = NormalZetherToken(t).auditorState();
        bytes memory ya = NormalZetherToken(t).auditorKey();
        r = string.concat(
            "{",
            _kv("name", _q(c.name)),
            ", ",
            _kv("seed", vm.toString(160 + i)),
            ", ",
            _kv("circuitId", _linked(c) ? "9" : "8"),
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

    // ------------------------------------------------------------------ the rows (Task 22; Task 26's pages read them too)

    string hrows;

    /// The proved rows of this scenario (`hidden-entries.json`).
    function _hLoad() internal {
        hrows = vm.readFile(_path(HIDDENS));
    }

    struct HRow {
        address t;
        ZetherPoolTypes.ZetherPoolWithdrawHidden w;
        ZetherPoolTypes.ZetherPoolCredit credit;
        ZetherPoolTypes.ZetherPoolCreditSigma sigma;
        ZetherPoolTypes.ZetherPoolDelivery delivery;
        ZetherPoolTypes.ZetherPoolAuditorLink link;
        bytes proof;
    }

    function _k(uint256 i, string memory f) internal pure returns (string memory) {
        return string.concat(".rows[", vm.toString(i), "].", f);
    }

    function _b(uint256 i, string memory f) internal view returns (bytes32) {
        return vm.parseJsonBytes32(hrows, _k(i, f));
    }

    function _n(uint256 i, string memory f) internal view returns (uint256) {
        return vm.parseJsonUint(hrows, _k(i, f));
    }

    function _pt(uint256 i, string memory f) internal view returns (IZetherToken.G1 memory) {
        return abi.decode(vm.parseJsonBytes(hrows, _k(i, f)), (IZetherToken.G1));
    }

    function _wh(uint256 i) internal view returns (ZetherPoolTypes.ZetherPoolWithdrawHidden memory w) {
        (w.chainUid, w.root, w.aspRoot, w.nullifier, w.changeLeaf) =
        (_b(i, "w.chainUid"), _b(i, "w.root"), _b(i, "w.aspRoot"), _b(i, "w.nullifier"), _b(i, "w.changeLeaf"));
        (w.recipient, w.wMemo, w.relayer) = (_b(i, "w.recipient"), _b(i, "w.wMemo"), _b(i, "w.relayer"));
        (w.fee, w.validUntilBlock) = (uint64(_n(i, "w.fee")), uint64(_n(i, "w.validUntilBlock")));
    }

    function _pok(uint256 i, string memory p) internal view returns (ZetherPoolTypes.ZetherPoolOpeningPok memory k) {
        k.a = _pt(i, string.concat(p, ".pok.a"));
        (k.zV, k.zR0, k.zR1) =
        (_n(i, string.concat(p, ".pok.zV")), _n(i, string.concat(p, ".pok.zR0")), _n(i, string.concat(p, ".pok.zR1")));
    }

    /// Row `i` of `hidden-entries.json`: its token, its name the case's, its `ctx` the library's (ZAP-0061).
    function _hrow(uint256 i) internal view returns (HRow memory r) {
        HCase memory c = _hcase(i);
        assertEq(vm.parseJsonString(hrows, _k(i, "name")), c.name, "row order");
        ZetherPoolTypes.ZetherPoolDelivery memory none;
        r = _hrowAt(i, _tokenOf(c), _linked(c), none);
    }

    /// Row `i` of `hrows` on token `t`, the auditor link as `on` says, with the delivery `d`; its `ctx` the library's.
    function _hrowAt(uint256 i, address t, bool on, ZetherPoolTypes.ZetherPoolDelivery memory d)
        internal
        view
        returns (HRow memory r)
    {
        r = _hread(i, t, on, d);
        (bytes32 sep,) = _separator(r.t);
        assertEq(
            uint256(th.withdrawHiddenCtx(sep, r.w, r.credit, r.delivery, r.link, on)) % ZetherPoolTypes.R,
            uint256(_b(i, "ctx")),
            "the row's ctx is the library's (ZAP-0061)"
        );
    }

    /// The same without the check of its `ctx`.
    function _hread(uint256 i, address t, bool on, ZetherPoolTypes.ZetherPoolDelivery memory d)
        internal
        view
        returns (HRow memory r)
    {
        r.t = t;
        assertEq(vm.parseJsonAddress(hrows, _k(i, "token")), r.t, "the row's token");
        r.delivery = d;
        r.w = _wh(i);
        r.credit = ZetherPoolTypes.ZetherPoolCredit(
            _pt(i, "credit.cW"), _pt(i, "credit.dW"), _pt(i, "credit.cWa"), _pt(i, "credit.dWa"), _pt(i, "credit.cCpW")
        );
        ZetherPoolTypes.ZetherPoolCreditSigma memory s;
        (s.a1, s.a2, s.a3, s.a4, s.a5) =
        (_pt(i, "sigma.a1"), _pt(i, "sigma.a2"), _pt(i, "sigma.a3"), _pt(i, "sigma.a4"), _pt(i, "sigma.a5"));
        (s.zW, s.zS, s.zT, s.zR0, s.zR1) =
        (_n(i, "sigma.zW"), _n(i, "sigma.zS"), _n(i, "sigma.zT"), _n(i, "sigma.zR0"), _n(i, "sigma.zR1"));
        s.pok = _pok(i, "sigma");
        r.sigma = s;
        if (on) {
            ZetherPoolTypes.ZetherPoolAuditorLink memory l;
            (l.cA, l.dA, l.cCp) = (_pt(i, "link.cA"), _pt(i, "link.dA"), _pt(i, "link.cCp"));
            (l.a1, l.a2, l.a3) = (_pt(i, "link.a1"), _pt(i, "link.a2"), _pt(i, "link.a3"));
            (l.zL, l.zT, l.zR0, l.zR1) = (_n(i, "link.zL"), _n(i, "link.zT"), _n(i, "link.zR0"), _n(i, "link.zR1"));
            l.pok = _pok(i, "link");
            r.link = l;
        }
        r.proof = vm.parseJsonBytes(hrows, _k(i, "proof"));
    }

    function _send(HRow memory r) internal {
        IZetherPool(r.t).mtxPoolWithdrawHidden(r.w, r.credit, r.sigma, r.delivery, r.link, r.proof);
    }
}

/// @notice Writes `hidden-fixture.json` and `hidden-gas-fixture.json` with `HIDDEN_FIXTURE=1`, else checks them (the L2 plan's controller call 25). Two
///         steps, from `smartcontracts/evm` (each in `scripts/capped`): 1. `HIDDEN_FIXTURE=1 forge test --match-path
///         test/zether/pool/harness/PoolHiddenFixture.t.sol`; 2. `zether-pool-vectors hiddens write` (the proofs;
///         `hidden-entries.json`) and `hiddens-gas write` (`hidden-gas-entries.json`). UNAUDITED.
contract PoolHiddenFixtureTest is PoolHiddenBase {
    function setUp() public {
        _hiddenScenario();
        _rotatedToken();
    }

    function test_writeHiddenFixture() public {
        string memory rows;
        for (uint256 i; i < HROWS; ++i) {
            rows = string.concat(rows, i == 0 ? "" : ",\n    ", _hfixtureRow(i));
        }
        _file(HFIX, "the state of each hidden-amount withdraw row (L2 plan controller call 25)", rows);
    }

    function test_writeHiddenGasFixture() public {
        _gasTokens();
        string memory rows = string.concat(_hfixtureRow(10), ",\n    ", _hfixtureRow(11));
        _file(HGFIX, "the state of each hidden-amount withdraw whose gas the SDK's rows hold", rows);
    }

    function _file(string memory f, string memory what, string memory rows) private {
        string memory out = string.concat(
            "{\n  ",
            _kv(
                "comment",
                _q(
                    string.concat(
                        "Written by test/zether/pool/harness/PoolHiddenFixture.t.sol (HIDDEN_FIXTURE=1), do not edit: ",
                        what,
                        ". Test keys only. UNAUDITED."
                    )
                )
            ),
            ",\n  ",
            _kv("rows", string.concat("[\n    ", rows, "\n  ]")),
            "\n}\n"
        );
        if (vm.envOr("HIDDEN_FIXTURE", false)) {
            vm.writeFile(_path(f), out);
        } else {
            assertEq(out, vm.readFile(_path(f)), string.concat(f, " is current (HIDDEN_FIXTURE=1 rewrites it)"));
        }
    }
}
