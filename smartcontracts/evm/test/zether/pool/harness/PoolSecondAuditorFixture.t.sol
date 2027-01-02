// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {IZetherToken} from "../../../../src/zether/IZetherToken.sol";
import {IZetherSecondAuditor, IZetherSecondAuditorTax} from "../../../../src/zether/IZetherSecondAuditor.sol";
import {ZetherPoolTypes} from "../../../../src/zether/pool/ZetherPoolTypes.sol";
import {PoolHiddenBase} from "./PoolHiddenFixture.t.sol";
import {PoolTaxEntryBase} from "./PoolTaxEntryFixture.t.sol";

/// @notice The hidden withdraws with a second auditor C (spec 2026-12-27-second-auditor, plan Task Z8): each row is a built row of
///         `PoolHiddenBase`'s scenario with C, whose secret is `x`, and a reference. The proofs are the pool crate's
///         (`aud2-hidden-entries.json`). UNAUDITED.
abstract contract PoolSecondHiddenBase is PoolHiddenBase {
    uint256 internal constant SROWS = 10;
    uint256 internal constant X_C = 0xC410E;
    bytes32 internal constant PAY = keccak256("the reference's commitment");
    string internal constant SFIX = "/../vectors/zether-pool/aud2-hidden-fixture.json";
    string internal constant SECONDS = "/../vectors/zether-pool/aud2-hidden-entries.json";
    string internal constant SGFIX = "/../vectors/zether-pool/aud2-hidden-gas-fixture.json";
    string internal constant SGASES = "/../vectors/zether-pool/aud2-hidden-gas-entries.json";

    struct SCase {
        string name;
        uint256 base; // the built row
        uint256 x;
        bytes32 payId;
        string forge;
    }

    User internal chloe;

    /// The scenario, then C's registration and the tokens of kinds 3 and 11, which move no other token's address.
    function _secondScenario() internal {
        _hiddenScenario();
        chloe = _user(X_C, address(0xC4));
        _wrappedTokens();
    }

    function _scase(uint256 i) internal pure returns (SCase memory) {
        if (i == 0) return SCase("second_full", 0, X_C, PAY, "");
        if (i == 1) return SCase("second_none", 1, X_C, 0, "");
        if (i == 2) return SCase("second_optional_with", 2, X_C, 0, "");
        if (i == 3) return SCase("second_optional_without", 3, X_C, PAY, "");
        if (i == 4) return SCase("second_linked", 4, X_C, PAY, "");
        if (i == 5) return SCase("second_other_amount", 0, X_C, PAY, '{"cWa2": 601}');
        if (i == 6) return SCase("second_other_randomness", 3, X_C, PAY, '{"dWa": 77}');
        if (i == 7) return SCase("second_shared_auditor", 3, X_AUD, 0, "");
        if (i == 8) return SCase("second_wrapped", 8, X_C, PAY, "");
        return SCase("second_wrapped_regulated", 9, X_C, 0, "");
    }

    /// The gas rows (`aud2-hidden-gas-entries.json`): each record mode with the token's auditor's copy, without the link and with it.
    function _gcase(uint256 i) internal pure returns (SCase memory) {
        if (i == 0) return SCase("bundle", 2, X_C, PAY, "");
        if (i == 1) return SCase("compact", 11, X_C, PAY, "");
        if (i == 2) return SCase("bundle_link", 10, X_C, PAY, "");
        return SCase("compact_link", 4, X_C, PAY, "");
    }

    function _sfixtureRow(SCase memory c, uint256 seed) internal view returns (string memory r) {
        r = vm.replace(_hfixtureRow(c.base), _q(_hcase(c.base).name), _q(c.name));
        r = vm.replace(r, _kv("seed", vm.toString(160 + c.base)), _kv("seed", vm.toString(seed)));
        string memory own =
            string.concat("{", _kv("x", vm.toString(c.x)), ", ", _kv("payId", _q(vm.toString(c.payId))), "}");
        if (bytes(c.forge).length != 0) own = string.concat(own, ", ", _kv("forge", c.forge));
        r = vm.replace(r, _kv("fee", "5"), string.concat(_kv("fee", "5"), ", ", _kv("second", own)));
    }

    struct SRow {
        HRow r;
        IZetherSecondAuditor.ZetherPoolWithdrawHiddenSecondAuditorArgs a;
    }

    /// Row `i` of `aud2-hidden-entries.json`; the token's statement view gives its digest.
    function _srow(uint256 i) internal view returns (SRow memory) {
        return _srow(i, _scase(i));
    }

    function _srow(uint256 i, SCase memory c) internal view returns (SRow memory s) {
        HCase memory h = _hcase(c.base);
        assertEq(vm.parseJsonString(hrows, _k(i, "name")), c.name, "row order");
        ZetherPoolTypes.ZetherPoolDelivery memory none;
        s.r = _hread(i, _tokenOf(h), _linked(h), none);
        (s.a.secondAuditorUA, s.a.payId) = (_b(i, "second.secondAuditorUA"), _b(i, "second.payId"));
        (s.a.cWa2, s.a.a6) = (_pt(i, "second.cWa2"), _pt(i, "second.a6"));
        assertEq(s.a.secondAuditorUA, _uaOfKey(c.x));
        assertEq(_statementOf(s), _b(i, "digest"), "the pool crate's statement digest");
    }

    function _statementOf(SRow memory s) internal view returns (bytes32) {
        return IZetherSecondAuditor(s.r.t)
            .poolWithdrawHiddenSecondAuditorStatement(s.r.w, s.r.credit, s.a, s.r.delivery, s.r.link);
    }

    function _send(SRow memory s) internal {
        IZetherSecondAuditor(s.r.t)
            .mtxPoolWithdrawHiddenSecondAuditor(s.r.w, s.r.credit, s.a, s.r.sigma, s.r.delivery, s.r.link, s.r.proof);
    }
}

/// @notice The taxed payments from the pool with C (Task Z8t), on `PoolTaxEntryBase`'s tokens: `aud2-tax-entries.json`. UNAUDITED.
abstract contract PoolSecondTaxBase is PoolTaxEntryBase {
    uint256 internal constant X_C = 0xC410E;
    string internal constant STFIX = "/../vectors/zether-pool/aud2-tax-fixture.json";
    string internal constant STAXES = "/../vectors/zether-pool/aud2-tax-entries.json";
    string internal constant STGFIX = "/../vectors/zether-pool/aud2-tax-gas-fixture.json";
    string internal constant STGASES = "/../vectors/zether-pool/aud2-tax-gas-entries.json";

    User internal chloe;
    /// The row whose C is the token's shared auditor.
    string internal constant SHARED = "second_shared_auditor";

    function _secondTaxScenario() internal {
        _taxStack();
        t10 = _ttoken(10, 1, true, false, 0x400, 4);
        t11 = _ttoken(11, 1, true, false, 0x420, 1);
        tOpt = _ttoken(10, 2, false, false, 0x440, 2);
        tNone = _ttoken(10, 0, false, false, 0x450, 1);
        tDear = _ttoken(10, 1, false, true, 0x460, 1);
        chloe = _user(X_C, address(0xC4));
        tFile = STAXES;
        _add("second_t1_c_both", t10, 0, 2, 1, 3);
        _last().relayer = 0;
        _add("second_t1", t10, 1, 2, 0, 0);
        _add("second_wrapped", t11, 0, 2, 1, 0);
        _add("second_optional_with", tOpt, 0, 2, 1, 0);
        _add("second_optional_without", tOpt, 1, 2, 1, 1);
        _last().copies = false;
        _add("second_none", tNone, 0, 2, 0, 0);
        _last().copies = false;
        _add("second_dear", tDear, 0, 3, 2, 3); // the longest form on the dearest circuit
        _add("second_other_amount", t10, 2, 2, 0, 0);
        _last().forge = "secondCopy";
        _add("second_other_randomness", tOpt, 1, 2, 1, 0);
        (_last().copies, _last().forge) = (false, "secondRandomness");
        _add(SHARED, tOpt, 1, 2, 1, 0);
        _last().copies = false;
        _add("second_long", t10, 3, 3, 2, 3); // the same on the cheapest
    }

    /// The SDK's 78 rows with C (`_sdkForms`), on the twin's two tokens.
    function _secondGasScenario() internal {
        _taxStack();
        address cheap = _ttoken(10, 1, false, false, 0x300, 13);
        address dear = _ttoken(10, 1, false, true, 0x340, 13);
        chloe = _user(X_C, address(0xC4));
        tFile = STGASES;
        _sdkForms("c8", cheap);
        _sdkForms("c15", dear);
    }

    function _xOf(uint256 i) internal view returns (uint256) {
        return keccak256(bytes(trows[i].name)) == keccak256(bytes(SHARED)) ? X_AUD : X_C;
    }

    struct STCall {
        TCall c;
        IZetherSecondAuditorTax.ZetherPoolPayWithTaxSecondAuditorArgs a;
        bytes32 digest;
    }

    /// The call of the row `name`; the token in the row's form.
    function _readySecond(string memory name) internal returns (STCall memory s) {
        uint256 i = _indexOf(name);
        s.c = _ready(name);
        (s.a, s.digest) = this.loadSecond(i);
        (s.a.envelopePayee, s.a.envelopeTax, s.a.splitMemo) = (s.c.envelopePayee, s.c.envelopeTax, s.c.splitMemo);
        assertEq(s.a.secondAuditorUA, _uaOfKey(_xOf(i)));
        assertEq(_statementOf(s), s.digest, "the pool crate's statement digest");
    }

    function loadSecond(uint256 i)
        external
        returns (IZetherSecondAuditorTax.ZetherPoolPayWithTaxSecondAuditorArgs memory a, bytes32 digest)
    {
        vm.pauseGasMetering(); // as `load`: the file is read into memory, and no measured call
        string memory j = vm.readFile(_path(tFile));
        a.secondAuditorUA = vm.parseJsonBytes32(j, _k(i, "second.secondAuditorUA"));
        a.cA2 = abi.decode(vm.parseJsonBytes(j, _k(i, "second.cA2")), (IZetherToken.G1));
        a.a7 = abi.decode(vm.parseJsonBytes(j, _k(i, "second.a7")), (IZetherToken.G1));
        digest = vm.parseJsonBytes32(j, _k(i, "digest"));
        vm.resumeGasMetering();
    }

    function _statementOf(STCall memory s) internal view returns (bytes32) {
        return IZetherSecondAuditorTax(s.c.t)
            .poolPayWithTaxSecondAuditorStatement(s.c.p, s.c.credit, s.a, s.c.delivery, s.c.link);
    }

    function _sdata(STCall memory s) internal pure returns (bytes memory) {
        return abi.encodeCall(
            IZetherSecondAuditorTax.mtxPoolPayWithTaxSecondAuditor,
            (s.c.p, s.c.credit, s.a, s.c.sigma, s.c.ranges, s.c.delivery, s.c.link, s.c.proof)
        );
    }

    /// The call of `s` by `RELAYER`, its revert bubbled.
    function _paySecond(STCall memory s) internal {
        vm.prank(RELAYER);
        (bool ok, bytes memory ret) = s.c.t.call(_sdata(s));
        if (!ok) {
            assembly ("memory-safe") {
                revert(add(ret, 32), mload(ret))
            }
        }
    }
}

/// @notice Writes the four fixtures with `AUD2_FIXTURE=1`, else checks them. Two steps, from `smartcontracts/evm` (each in
///         `scripts/capped`): 1. `AUD2_FIXTURE=1 forge test --match-path
///         test/zether/pool/harness/PoolSecondAuditorFixture.t.sol`; 2. `zether-pool-vectors aud2-hiddens write` `aud2-taxes write`,
///         `aud2-hiddens-gas write` and `aud2-taxes-gas write` (the proofs). UNAUDITED.
contract PoolSecondHiddenFixtureTest is PoolSecondHiddenBase {
    function test_writeSecondHiddenFixture() public {
        _secondScenario();
        string memory rows;
        for (uint256 i; i < SROWS; ++i) {
            rows = string.concat(rows, i == 0 ? "" : ",\n    ", _sfixtureRow(_scase(i), 180 + i));
        }
        _file(SFIX, "the state of each hidden withdraw with a second auditor", rows);
    }

    function test_writeSecondHiddenGasFixture() public {
        _secondScenario();
        _gasTokens();
        string memory rows;
        for (uint256 i; i < 4; ++i) {
            rows = string.concat(rows, i == 0 ? "" : ",\n    ", _sfixtureRow(_gcase(i), 200 + i));
        }
        _file(SGFIX, "the state of each hidden withdraw with a second auditor whose gas the SDK's rows hold", rows);
    }

    function _file(string memory f, string memory what, string memory rows) private {
        string memory out = string.concat(
            "{\n  ",
            _kv(
                "comment",
                _q(
                    string.concat(
                        "Written by test/zether/pool/harness/PoolSecondAuditorFixture.t.sol (AUD2_FIXTURE=1), do not edit: ",
                        what,
                        ". Test keys only. UNAUDITED."
                    )
                )
            ),
            ",\n  ",
            _kv("rows", string.concat("[\n    ", rows, "\n  ]")),
            "\n}\n"
        );
        if (vm.envOr("AUD2_FIXTURE", false)) vm.writeFile(_path(f), out);
        else assertEq(out, vm.readFile(_path(f)), string.concat(f, " is current (AUD2_FIXTURE=1 rewrites it)"));
    }
}

contract PoolSecondTaxFixtureTest is PoolSecondTaxBase {
    function test_writeSecondTaxFixture() public {
        _secondTaxScenario();
        _file(STFIX, 80);
    }

    function test_writeSecondTaxGasFixture() public {
        _secondGasScenario();
        _file(STGFIX, 400);
    }

    function _file(string memory f, uint256 seed) private {
        string memory rows;
        for (uint256 i; i < trows.length; ++i) {
            string memory s = _tfixtureRow(i, seed + i);
            string memory own = string.concat(
                "{", _kv("x", vm.toString(_xOf(i))), ", ", _kv("payId", _q(vm.toString(bytes32(0)))), "}"
            );
            string memory name = _kv("name", _q(trows[i].name));
            s = vm.replace(s, name, string.concat(name, ", ", _kv("second", own)));
            rows = string.concat(rows, i == 0 ? "" : ",\n    ", s);
        }
        _writeOrCheck(f, "AUD2_FIXTURE", rows);
    }
}
