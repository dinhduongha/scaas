// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {IOpenFactory} from "../../../src/factory/IOpenFactory.sol";
import {IFactoryToken} from "../../../src/factory/IFactoryToken.sol";
import {IZetherToken} from "../../../src/zether/IZetherToken.sol";
import {ZetherTypes} from "../../../src/zether/ZetherTypes.sol";
import {IZetherPool} from "../../../src/zether/pool/IZetherPool.sol";
import {poolGasRow} from "../../gas/SdkGasConfZetherPool.sol";
import {ZetherPoolLib} from "../../../src/zether/pool/ZetherPoolLib.sol";
import {ZetherPoolStore} from "../../../src/zether/pool/ZetherPoolStore.sol";
import {PoseidonBls} from "../../../src/zether/pool/PoseidonBls.sol";
import {zetherEnv} from "../../helpers/Catalogue.sol";
import {ZUID} from "../helpers/ZetherFixture.sol";
import {PoolFixture} from "./harness/PoolFixture.sol";

/// @notice zether-pool L2 Task 14 (ZAP-0001's resolution, ZAP-0002, ZAP-0003, ZAP-0066's first views): the creation checks of the
///         Zether pool field, in ZAP-0002's order, on the four Zether kinds over the five-dependency env (and the shared
///         four-dependency one). One table of cases, each a named test; `test_createVectors` runs them all and checks
///         `smartcontracts/vectors/zether-pool/create.json` (`POOL_VECTORS=1` writes it). UNAUDITED.
contract PoolCreateTest is PoolFixture {
    struct Case {
        string name;
        uint8 kind;
        uint8 set;
        bool auditor;
        bool pqzOff; // `pqzPool.mode = 2`, the other design's field set
        IFactoryToken.ZetherPoolConfig z;
        int8 want; // 1 on, 0 off, -1 refused with `err` (4 bytes: the selector only, its argument a gas figure)
        bytes err;
    }

    uint8 internal constant DEFAULT = 0;
    uint8 internal constant CUSTOM = 1;
    uint8 internal constant OFF = 2;
    uint256 internal constant MAX = uint256(1) << 40; // the fixture tokens' `maxShielded`
    uint256 internal constant N = 52;
    uint256 internal saltN;

    function setUp() public {
        _poolStack();
    }

    function _inv(uint8 f) internal pure returns (bytes memory) {
        return abi.encodeWithSelector(IFactoryToken.PoolConfigInvalid.selector, f);
    }

    function _d(uint64 a, uint64 b) internal pure returns (uint64[] memory d) {
        d = new uint64[](2);
        (d[0], d[1]) = (a, b);
    }

    function _d1(uint64 a) internal pure returns (uint64[] memory d) {
        d = new uint64[](1);
        d[0] = a;
    }

    function _seq(uint256 n) internal pure returns (uint64[] memory d) {
        d = new uint64[](n);
        for (uint256 i; i < n; ++i) {
            d[i] = uint64(i + 1);
        }
    }

    /// Case `i` of the table: ZAP-0002's creation vectors, then its `CUSTOM` refusals in the list's order (each with its
    /// accepted control), then a two-fault row per neighbouring pair of checks.
    function _case(uint256 i) internal returns (Case memory c) {
        c.kind = 2;
        c.set = SET_OK;
        c.want = 1;
        IFactoryToken.ZetherPoolConfig memory z = c.z;
        if (i == 0) c.name = "default_plain2_eligible_on";
        if (i == 1) (c.name, c.kind) = ("default_plain3_eligible_on", 3);
        if (i == 2) (c.name, c.set, c.want) = ("default_noVerifierSet_off_2", SET_NONE, 0);
        if (i == 3) (c.name, c.kind, c.set, c.want) = ("default_noVerifierSet_off_3", 3, SET_NONE, 0);
        if (i == 4) (c.name, c.kind, c.want) = ("default_kind10_off", 10, 0);
        if (i == 5) (c.name, c.kind, c.want) = ("default_kind11_off", 11, 0);
        if (i >= 6 && i <= 9) {
            uint8[4] memory ks = [2, 3, 10, 11];
            (c.name, c.kind, z.mode, c.want) = ("off_everyZetherKind", ks[i - 6], OFF, 0);
        }
        if (i == 10) (c.name, c.set, z.mode, c.want) = ("off_noVerifierSet", SET_NONE, OFF, 0);
        if (i == 11) (c.name, c.set, c.want) = ("default_probeStarved", SET_STARVED, -1);
        if (i == 12) (c.name, c.set, c.want) = ("default_probeFails", SET_FAILS, -1);
        if (i == 13) (c.name, c.set, z.mode, c.want) = ("custom_probeStarved", SET_STARVED, CUSTOM, -1);
        if (i == 14) (c.name, c.set, z.mode, c.want) = ("custom_probeFails", SET_FAILS, CUSTOM, -1);
        if (i >= 11 && i <= 14) c.err = abi.encodePacked(IZetherPool.ProbeGasLow.selector);
        if (i == 15) {
            (c.name, c.set, z.mode, c.want) = ("custom_noVerifierSet", SET_NONE, CUSTOM, -1);
            c.err = abi.encodeWithSelector(IFactoryToken.ConfigFieldForOtherKind.selector, uint8(4));
        }
        if (i == 16) {
            (c.name, c.pqzOff, c.want) = ("pqzPoolOff_onZetherKind", true, -1);
            c.err = abi.encodeWithSelector(IFactoryToken.ConfigFieldForOtherKind.selector, uint8(4));
        }
        if (i == 17) (c.name, z.ragequitMode, c.want, c.err) = ("default_oneFieldSet", 1, -1, _inv(3));
        if (i == 18) (c.name, z.mode, z.denominations, c.want, c.err) = ("off_oneFieldSet", OFF, _d1(1), -1, _inv(2));
        if (i == 19) (c.name, z.mode, c.want, c.err) = ("mode3", 3, -1, _inv(1));
        if (i == 20) {
            (c.name, z.mode, z.depositProofSystem, c.want) = ("custom_lego_notBuilt", CUSTOM, 1, -1);
            c.err = abi.encodeWithSelector(IZetherPool.DepositProofSystemNotBuilt.selector);
        }
        if (i == 21) (c.name, z.mode) = ("custom_lego_control", CUSTOM);
        if (i == 22) (c.name, z.mode, z.depositProofSystem, c.want, c.err) = ("custom_dps2", CUSTOM, 2, -1, _inv(7));
        if (i == 23) {
            (c.name, c.set, z.mode, c.want) = ("custom_probeFalse", SET_FALSE, CUSTOM, -1);
            c.err = abi.encodeWithSelector(IZetherToken.VerifierUnsupportedOnThisChain.selector, _set(SET_FALSE), "");
        }
        if (i == 24) (c.name, c.set, c.want) = ("default_probeFalse_off", SET_FALSE, 0);
        if (i == 25 || i == 26) {
            (c.name, c.set, c.want) = (i == 25 ? "default_badKey" : "custom_badKey", SET_BAD_KEY, -1);
            z.mode = i == 25 ? DEFAULT : CUSTOM;
            c.err = abi.encodeWithSelector(IZetherPool.PoolKeyDigest.selector, uint8(18));
        }
        if (i == 27) (c.name, c.auditor) = ("default_auditorFull_on", true);
        // CUSTOM refusals, ZAP-0002's order, each against an accepted config (its control the row after it where one is
        // needed)
        if (i >= 28) z.mode = CUSTOM;
        if (i == 28) {
            (c.name, z.denominations, c.want, c.err) = ("custom_refusal_denominationsNine", _seq(9), -1, _inv(2));
        }
        if (i == 29) (c.name, z.denominations) = ("custom_control_denominationsEight", _seq(8));
        if (i == 30) {
            (c.name, z.denominations, c.want, c.err) = ("custom_refusal_notIncreasing", _d(2, 2), -1, _inv(2));
        }
        if (i == 31) (c.name, z.denominations, c.want, c.err) = ("custom_refusal_zero", _d(0, 1), -1, _inv(2));
        if (i == 32) {
            (c.name, z.denominations, c.want, c.err) = ("custom_refusal_aboveMax", _d1(uint64(MAX + 1)), -1, _inv(2));
        }
        if (i == 33) (c.name, z.denominations) = ("custom_control_atMax", _d1(uint64(MAX)));
        if (i == 34) (c.name, z.ragequitMode, c.want, c.err) = ("custom_refusal_ragequitMode", 2, -1, _inv(3));
        if (i == 35) (c.name, z.auditorLink, c.want, c.err) = ("custom_refusal_linkNoAuditor", true, -1, _inv(4));
        if (i == 36) (c.name, z.auditorLink, c.auditor) = ("custom_control_linkWithAuditor", true, true);
        if (i == 37) (c.name, z.associationMode, c.want, c.err) = ("custom_refusal_associationMode", 3, -1, _inv(5));
        if (i == 38) {
            (c.name, z.associationMode, z.ragequitMode) = ("custom_refusal_chainDerivedPlainKind", 1, 1);
            (c.want, c.err) = (-1, _inv(5));
        }
        if (i == 39) (c.name, c.kind, z.associationMode, z.ragequitMode) = ("custom_control_chainDerived10", 10, 1, 1);
        if (i == 40) {
            (c.name, c.kind, z.associationMode, c.want, c.err) =
            ("custom_refusal_chainDerivedLineage", 10, 1, -1, _inv(3));
        }
        if (i == 41) (c.name, z.aspUA, c.want, c.err) = ("custom_refusal_aspWithoutNamedAsp", _asp(), -1, _inv(6));
        if (i == 42) (c.name, z.associationMode, c.want, c.err) = ("custom_refusal_namedAspZero", 2, -1, _inv(6));
        if (i == 43) {
            (c.name, z.associationMode, z.aspUA) = ("custom_refusal_namedAspUnregistered", 2, bytes32(uint256(0xA5)));
            (c.want, c.err) = (-1, _inv(6));
        }
        if (i == 44) (c.name, z.associationMode, z.aspUA) = ("custom_control_namedAsp", 2, _asp());
        // two faults, neighbouring checks: the earlier one reports
        if (i == 45) (c.name, z.denominations, z.ragequitMode) = ("two_denominations_ragequit", _d(2, 2), 2);
        if (i == 46) (c.name, z.ragequitMode, z.auditorLink) = ("two_ragequit_link", 2, true);
        if (i == 47) (c.name, z.auditorLink, z.associationMode) = ("two_link_association", true, 3);
        if (i == 48) (c.name, z.associationMode) = ("two_chainDerivedPlain_lineage", 1);
        if (i == 49) (c.name, c.kind, z.associationMode, z.aspUA) = ("two_lineage_asp", 10, 1, _asp());
        if (i == 50) (c.name, z.associationMode, z.depositProofSystem) = ("two_namedAspZero_dps", 2, 2);
        if (i == 51) (c.name, z.ragequitMode, z.depositProofSystem) = ("two_ragequit_lego", 2, 1);
        if (i >= 45) c.want = -1;
        if (i == 45) c.err = _inv(2);
        if (i == 46 || i == 49 || i == 51) c.err = _inv(3);
        if (i == 47) c.err = _inv(4);
        if (i == 48) c.err = _inv(5);
        if (i == 50) c.err = _inv(6);
        c.z = z;
    }

    function _asp() internal view returns (bytes32) {
        return ZetherTypes.UA.unwrap(alice.ua);
    }

    function _config(Case memory c) internal returns (IFactoryToken.TokenConfig memory cfg) {
        if (c.auditor) aMode = uint8(ZetherTypes.AuditorMode.FULL);
        cfg = _pcfg(c.kind, c.auditor, c.z);
        if (c.pqzOff) cfg.conf.pqzPool.mode = 2;
    }

    /// Runs case `i` and checks its outcome; returns the token (0 when refused).
    function _check(uint256 i) internal returns (address t) {
        Case memory c = _case(i);
        uint64 v = _release(c.kind, c.set);
        bytes memory initArgs = abi.encode(_config(c));
        try factory.createToken(IOpenFactory.TokenKind(c.kind), v, initArgs, bytes32(++saltN)) returns (address a) {
            assertTrue(c.want >= 0, string.concat(c.name, ": created"));
            assertEq(IZetherPool(a).poolOn(), c.want == 1, string.concat(c.name, ": poolOn"));
            t = a;
        } catch (bytes memory err) {
            assertEq(c.want, -1, string.concat(c.name, ": refused"));
            if (c.err.length == 4) assertEq(bytes4(err), bytes4(c.err), string.concat(c.name, ": error"));
            else assertEq(err, c.err, string.concat(c.name, ": error"));
        }
    }

    function _checkRange(uint256 from, uint256 to) internal {
        for (uint256 i = from; i <= to; ++i) {
            _check(i);
        }
    }

    // ------------------------------------------------------------------ ZAP-0002's creation vectors

    /// Kinds 2 / 3 over the five-dependency env: on, the all-zero defaults stored (`poolConfig` all zero).
    function test_default_plainKinds_eligible_on() public {
        for (uint256 i; i < 2; ++i) {
            IFactoryToken.ZetherPoolConfig memory z = IZetherPool(_check(i)).poolConfig();
            assertEq(abi.encode(z), abi.encode(_zp(DEFAULT)), "the defaults");
        }
    }

    /// zether-pool L2 Task 32 (ZAP-0080's creation row, the deploy's fit check): kind 2 `DEFAULT` over the set (the probe,
    /// the four key digests, the sink, the empty roots), regular and state apart (`poolGasRow`).
    function test_sdkGas_createWithPool() public {
        uint64 v = _release(2, SET_OK);
        bytes memory cd = abi.encodeCall(
            factory.createToken,
            (IOpenFactory.TokenKind.NORMAL_ZETHER, v, abi.encode(_pcfg(2, false, _zp(DEFAULT))), bytes32("gas"))
        );
        (bool ok, bytes memory ret) = address(factory).call(cd);
        assertTrue(ok, "created");
        poolGasRow("zether_createToken_fresh_pool", cd);
        assertTrue(IZetherPool(abi.decode(ret, (address))).poolOn(), "the pool on");
    }

    function test_default_noVerifierSet_off() public {
        _checkRange(2, 3);
    }

    /// Controller call 12: `Catalogue`'s shared env has four dependencies, so every existing fixture's token is pool-off.
    function test_sharedZetherEnvHasFourDeps_poolOff() public {
        IFactoryToken.Env memory e =
            zetherEnv(address(factory), ZUID, address(reg), address(1), address(2), address(3), address(4));
        assertEq(e.deps.length, 4, "Catalogue's Zether env");
        assertEq(_zenv().deps.length, 4, "the fixture's");
        address t = factory.createToken(IOpenFactory.TokenKind.NORMAL_ZETHER, 1, abi.encode(_cfg(false, MAX)), "s4");
        assertFalse(IZetherPool(t).poolOn(), "a fixture token");
        assertEq(IZetherPool(t).poolConfig().mode, OFF, "read as OFF");
    }

    function test_default_kinds10_11_off() public {
        _checkRange(4, 5);
    }

    function test_off_everyZetherKind() public {
        _checkRange(6, 10);
    }

    function test_probeStarvedOrFailing_ProbeGasLow_bothModes() public {
        _checkRange(11, 14);
    }

    function test_custom_noVerifierSet_ConfigFieldForOtherKind() public {
        _check(15);
    }

    function test_pqzPoolOff_onZetherKind_reverts() public {
        _check(16);
    }

    function test_defaultOrOff_oneField_and_mode3_refused() public {
        _checkRange(17, 19);
    }

    /// `depositProofSystem = 1` refused, nothing deployed; the same config at 0 accepted (answer 3); 2 is field 7.
    function test_custom_lego_DepositProofSystemNotBuilt() public {
        _checkRange(20, 22);
    }

    function test_custom_probeFalse_VerifierUnsupported() public {
        _check(23);
    }

    function test_default_probeFalse_off() public {
        _check(24);
    }

    /// A release whose key digests do not match: `PoolKeyDigest` under `DEFAULT` too.
    function test_defaultBuildsAsCustom() public {
        _checkRange(25, 26);
    }

    /// `auditorMode = FULL`: `DEFAULT` still on, the auditor link off.
    function test_auditorDoesNotChangeDefault() public {
        address t = _check(27);
        assertEq(uint8(IZetherToken(t).auditorMode()), uint8(ZetherTypes.AuditorMode.FULL), "FULL");
        assertFalse(IZetherPool(t).poolConfig().auditorLink, "link off");
    }

    function test_custom_refusal_denominations() public {
        _checkRange(28, 33);
    }

    function test_custom_refusal_ragequitMode() public {
        _check(34);
    }

    function test_custom_refusal_auditorLink() public {
        _checkRange(35, 36);
    }

    function test_custom_refusal_associationMode() public {
        _check(37);
    }

    function test_custom_refusal_chainDerivedPlainKind() public {
        _checkRange(38, 39);
    }

    function test_custom_refusal_chainDerivedLineage() public {
        _check(40);
    }

    function test_custom_refusal_asp() public {
        _checkRange(41, 44);
    }

    function test_custom_twoFaultRows() public {
        _checkRange(45, 51);
    }

    /// A `CUSTOM` pool's fields stored and read back (`poolConfig`, mode 1).
    function test_custom_configReadBack() public {
        address t = _check(44);
        IFactoryToken.ZetherPoolConfig memory z = IZetherPool(t).poolConfig();
        assertEq(abi.encode(z), abi.encode(_case(44).z), "the creator's fields");
    }

    /// ZAP-0003: `H_pool`, `poolId`, the empty root in the window; under `CHAIN_DERIVED` the empty association root.
    function test_initFixes() public {
        address t = _check(0);
        bytes memory h = ZetherPoolLib._sinkKey(ZUID, t);
        assertEq(abi.encode(IZetherPool(t).poolSink()), h, "H_pool");
        assertEq(IZetherPool(t).poolId(), ZetherPoolLib._poolId(ZUID, t), "poolId");
        bytes32 empty = bytes32(PoseidonBls.zero(32));
        assertEq(_word(t, 38), empty, "roots[0]: the empty root");
        assertEq(uint64(uint256(_word(t, 5)) >> 64), 1, "rootCount 1");
        assertEq(_word(t, 108), bytes32(0), "no association root without CHAIN_DERIVED");
        t = _check(39);
        assertEq(_word(t, 108), empty, "assocRoots[0]: the empty association root");
        assertEq(uint32(uint256(_word(t, 138)) >> 32), 1, "assocWindow 1");
        assertEq(_word(t, 38), empty, "roots[0]");
    }

    function _word(address t, uint256 slot) internal view returns (bytes32) {
        return vm.load(t, bytes32(uint256(ZetherPoolStore.SLOT) + slot));
    }

    /// Each entry on a pool-off token reverts `PoolDisabled` (a row added by each entry task); Task 14 has no entry, so the
    /// views answer the off state.
    function test_tokenWithoutPoolEntriesRevert() public {
        address t = _check(2);
        assertFalse(IZetherPool(t).poolOn());
        assertEq(IZetherPool(t).poolId(), 0);
        assertEq(abi.encode(IZetherPool(t).poolSink()), abi.encode(IZetherToken.G1(0, 0, 0, 0)));
        assertEq(abi.encode(IZetherPool(t).poolConfig()), abi.encode(_zp(OFF)));
    }

    // ------------------------------------------------------------------ the probe is the chain's, never the gas

    /// Over every gas limit (steps of `STEP`), a `DEFAULT` creation on an eligible chain reverts or gives `poolOn() =
    /// true`, never false: directly, and relayed through the router's `mtxCreateToken` (the relayer sets the gas).
    function test_defaultCreationOverEveryGasLimit() public {
        uint64 v = _release(2, SET_OK);
        bytes memory initArgs = abi.encode(_pcfg(2, false, _zp(DEFAULT)));
        uint256 g0 = gasleft();
        factory.createToken(IOpenFactory.TokenKind.NORMAL_ZETHER, v, initArgs, "full");
        uint256 full = g0 - gasleft();
        uint256 step = 20_000;
        uint256 made;
        for (uint256 g = 200_000; g < full + 200_000; g += step) {
            try factory.createToken{gas: g}(IOpenFactory.TokenKind.NORMAL_ZETHER, v, initArgs, bytes32(g)) returns (
                address t
            ) {
                assertTrue(IZetherPool(t).poolOn(), string.concat("direct, gas ", vm.toString(g)));
                ++made;
            } catch {}
            bytes32 salt = bytes32(g + 1);
            bytes memory call = _relayedCall(2, v, initArgs, salt);
            vm.prank(relayer);
            (bool ok,) = address(router).call{gas: g + 100_000}(call);
            if (ok) {
                address t = factory.predictAddress(signer, 1, 2, salt);
                assertTrue(factory.isToken(t), "relayed: the token");
                assertTrue(IZetherPool(t).poolOn(), string.concat("relayed, gas ", vm.toString(g)));
                ++made;
            }
        }
        assertGt(made, 0, "some creations went through");
        emit log_named_uint("full creation gas", full);
    }

    // ------------------------------------------------------------------ the vectors

    /// Every case of the table; `POOL_VECTORS=1` writes `create.json`, else the built rows must equal it.
    function test_createVectors() public {
        string memory rows;
        for (uint256 i; i < N; ++i) {
            Case memory c = _case(i);
            _check(i);
            rows = string.concat(rows, i == 0 ? "" : ",\n", _row(c));
        }
        string memory doc = string.concat(
            "{\n\"_comment\": \"zether-pool L2 Task 14 (ZAP-2): the creation vectors of the Zether pool field. verifierSet: none (four",
            " env dependencies), ok, probeFalse (G1ADD empty), probeFails (G1ADD reverts), probeStarved (probeGas() out of reach),",
            " badKey (circuit 18's pinned digest not its key's). result on / off / revert; error the revert data, the selector",
            " alone where its argument is a gas figure. Written by test/zether/pool/PoolCreate.t.sol (POOL_VECTORS=1). UNAUDITED.\",\n",
            "\"rows\": [\n",
            rows,
            "\n]\n}\n"
        );
        string memory path = string.concat(vm.projectRoot(), "/../vectors/zether-pool/create.json");
        if (vm.envOr("POOL_VECTORS", false)) vm.writeFile(path, doc);
        else assertEq(vm.readFile(path), doc, "create.json (POOL_VECTORS=1 writes it)");
    }

    function _row(Case memory c) internal view returns (string memory) {
        string[6] memory setName = ["none", "ok", "probeFalse", "probeFails", "probeStarved", "badKey"];
        string memory d = "[";
        for (uint256 i; i < c.z.denominations.length; ++i) {
            d = string.concat(d, i == 0 ? "" : ",", vm.toString(c.z.denominations[i]));
        }
        string memory r = c.want == 1 ? "on" : c.want == 0 ? "off" : "revert";
        return string.concat(
            string.concat(
                "{\"name\": \"",
                c.name,
                "\", \"kind\": ",
                vm.toString(c.kind),
                ", \"verifierSet\": \"",
                setName[c.set],
                "\", \"auditorMode\": ",
                vm.toString(c.auditor ? uint8(ZetherTypes.AuditorMode.FULL) : 0),
                ", \"pqzPoolMode\": ",
                vm.toString(c.pqzOff ? 2 : 0)
            ),
            string.concat(
                ", \"zetherPool\": {\"mode\": ",
                vm.toString(c.z.mode),
                ", \"denominations\": ",
                d,
                "], \"ragequitMode\": ",
                vm.toString(c.z.ragequitMode),
                ", \"auditorLink\": ",
                c.z.auditorLink ? "true" : "false",
                ", \"associationMode\": ",
                vm.toString(c.z.associationMode),
                ", \"aspUA\": \"",
                vm.toString(c.z.aspUA),
                "\", \"depositProofSystem\": ",
                vm.toString(c.z.depositProofSystem)
            ),
            string.concat("}, \"result\": \"", r, "\", \"error\": \"", vm.toString(c.err), "\"}")
        );
    }
}
