// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {console2, Vm} from "forge-std/Test.sol";
import {ZetherTaxFixture} from "./helpers/ZetherTaxFixture.sol";
import {ZetherKeys} from "./helpers/ZetherKeys.sol";
import {localChainCall, localChainOn} from "./helpers/ZetherLocalChain.sol";
import {poolGasRow} from "../gas/SdkGasConfZetherPool.sol";
import {ZetherTypes} from "../../src/zether/ZetherTypes.sol";
import {MetaTxLib} from "../../src/common/MetaTxLib.sol";
import {IZetherTaxToken} from "../../src/zether/IZetherTaxToken.sol";

/// What `ZetherTaxGasTest` and the same payment with a second auditor measure: each form's call and its SDK row.
abstract contract ZetherTaxGasBase is ZetherTaxFixture {
    uint256 internal constant CAP = 1 << 24;
    /// A payment without an envelope names its reference all the same: the buyer hands it over.
    bool internal handedOver;

    function setUp() public virtual override {
        super.setUp();
        _public(tok, payer, 1000);
        _kemRecords();
    }

    function _call(uint256 m, uint256 f, uint256 n) internal returns (bytes memory cd) {
        cd = _build(m, f, n);
        vm.prank(relayer);
        (bool ok,) = address(tok).call{gas: CAP + 40_000_000}(cd);
        assertTrue(ok, "lands");
    }

    function _build(uint256 m, uint256 f, uint256 n) internal returns (bytes memory) {
        if (m == 0) _class(1, 3, 0, 0, false, 5);
        else if (m == 1) _class(1, 2, 80_000, 0, false, 0);
        else if (m == 3) _class(1, 2, 80_000, 120_000, true, 0);
        else if (m == 4) _class(1, 1, 0, 0, false, 0);
        if (f == 1) _floors(0, 5);
        else if (f == 2) _floors(5000, 0);
        uint256 tax = m == 4 ? 0 : 100;
        Pay memory p = f == 0 ? _pay(1000, tax) : _payFee(1000, tax, 5);
        if (f == 0) p.ben = cId;
        if (n != 0 || handedOver) p.payId = keccak256("invoice");
        if (n != 0) (p.env[0], p.version[0]) = (_env1680(1), 3);
        if (n == 2) (p.env[1], p.version[1]) = (_env1680(2), 4);
        MetaTxLib.UAEnvelope memory e = _nEnv(0, 3);
        IZetherTaxToken.ZetherTaxPay memory t = _args(p);
        return _signed(e, t, p);
    }

    /// The entry and its signed call of `t`.
    function _entry() internal pure virtual returns (string memory) {
        return "mtxConfidentialPayWithTax";
    }

    function _signed(MetaTxLib.UAEnvelope memory e, IZetherTaxToken.ZetherTaxPay memory t, Pay memory p)
        internal
        view
        virtual
        returns (bytes memory)
    {
        return _named(e, t, _proof(t, p, BAL, _uaBindingOf(tok, e)));
    }

    /// The buyer's auditor of the token's list, named under flag 1.
    function _nameListed() internal {
        (bytes memory key, bytes memory pop, bytes32 w) =
            (ZetherKeys.pub(0xB0D1E5, bls), _listPop(tok, 0xB0D1E5), _word());
        vm.startPrank(audHolder);
        tok.enrolAuditorKey(key, pop, w);
        tok.setUaAuditor(ZetherTypes.UA.unwrap(alice.ua), _uaOfKey(0xB0D1E5), w);
        vm.stopPrank();
        _nameAuditor(0xB0D1E5, 1);
    }

    /// T2 above a fee floor has no row of its own: without a maximum it has the bounds of T3 above a fee rate, within bounds
    /// those of T2 without a maximum above a fee rate, and each of these costs more.
    function _sdkForms(string memory suffix, uint256 n) internal {
        handedOver = true;
        string[5] memory ms = ["t3", "t2", "t1", "t2_bounds", "t1_zero"];
        for (uint256 m; m < 5; ++m) {
            _sdkRow(string.concat(ms[m], suffix), m, 0, n);
            if (m != 1 && m != 3) _sdkRow(string.concat(ms[m], "_c", suffix), m, 1, n);
            _sdkRow(string.concat(ms[m], "_d", suffix), m, 2, n);
        }
    }

    function _sdkRow(string memory name, uint256 m, uint256 f, uint256 n) internal {
        uint256 snap = vm.snapshotState();
        poolGasRow(string.concat("zether_", _entry(), "_fresh_", name), _call(m, f, n));
        vm.revertToState(snap);
    }
}

/// ZTX-0030, spec §8: what each form of a taxed payment costs on a token of kind 10, through the signed entry (the dearest
/// path), auditor on, a public outer fee, every credit a first credit. Each call is one isolated transaction; its regular
/// gas (EIP-7825's cap of 2^24, which forge does not enforce) and its state gas (EIP-8037) are asserted apart. The token
/// itself holds no such limit (`test_noGasCondition_inEntry`).
contract ZetherTaxGasTest is ZetherTaxGasBase {
    function _isWrapped() internal pure override returns (bool) {
        return false;
    }

    uint256 internal constant BLOCK = 60_000_000; // spec §8's example limit: regular + state of one transaction

    /// Tax mode `m` (T3 above a floor, T2 without a maximum, T1, T2 within bounds, T1 of 0 %), fee `f` (a public fee, a hidden fee above a
    /// floor, a hidden fee above a rate), `n` envelopes.
    function _form(uint256 m, uint256 f, uint256 n) internal returns (uint256 reg, uint256 st) {
        uint256 snap = vm.snapshotState();
        _call(m, f, n);
        Vm.Gas memory g = vm.lastCallGas();
        (reg, st) = (g.gasTotalUsed, uint256(int256(g.gasStateUsed)));
        vm.revertToState(snap);
    }

    function _row(uint256 m, uint256 f, uint256 n, uint256 reg, uint256 st) internal {
        (uint256 r, uint256 s) = _form(m, f, n);
        string[4] memory ms = ["T3 above a floor", "T2 without a maximum", "T1", "T2 within bounds"];
        string[3] memory fs = [" | public fee, M=2 | ", " | hidden fee, floor, M=3 | ", " | hidden fee, rate, M=3 | "];
        console2.log(
            string.concat(
                "ZTAX ",
                ms[m],
                fs[f],
                vm.toString(n),
                " envelopes | regular ",
                vm.toString(r),
                " | state ",
                vm.toString(s)
            )
        );
        assertLe(r, CAP, "regular within the transaction cap");
        assertLe(r + s, BLOCK, "regular and state within the block");
        assertApproxEqRel(r, reg, 0.01e18, "the regular pin");
        assertApproxEqRel(s, st, 0.01e18, "the state pin");
    }

    /// The SDK's rows (`sdk_gas/ZetherToken.json`, Z24): the relayed payment with two legs and with three, the dearest form with
    /// both envelopes, and the two-leg one for an auditor of the token's list under flag 1 (its two record words).
    function test_sdkGas_payWithTax() public {
        _sdkRow("t1", 2, 0, 0);
        _sdkRow("t1_c", 2, 1, 0);
        _sdkRow("t2_bounds_d_env2", 3, 2, 2);
        _nameListed();
        _sdkRow("t1_listed", 2, 0, 0);
    }

    /// The SDK's rows of every form a payment from the balance takes (`confidential::zether_tax_fit`, `TaxForm::variant`): the
    /// 13 pairs of legs and bounds the tax modes and the fee floors make (T1 of 0 % among them), each with 0, 1 and 2
    /// envelopes and a reference, with the copies for a listed auditor (the dearer one) and without them.
    function test_sdkGas_payWithTax_listed_env0() public {
        _nameListed();
        _sdkForms("_env0_listed", 0);
    }

    function test_sdkGas_payWithTax_listed_env1() public {
        _nameListed();
        _sdkForms("_env1_listed", 1);
    }

    function test_sdkGas_payWithTax_listed_env2() public {
        _nameListed();
        _sdkForms("_env2_listed", 2);
    }

    function test_sdkGas_payWithTax_noCopy_env0() public {
        audOut = true;
        _sdkForms("_env0_nocopy", 0);
    }

    function test_sdkGas_payWithTax_noCopy_env1() public {
        audOut = true;
        _sdkForms("_env1_nocopy", 1);
    }

    function test_sdkGas_payWithTax_noCopy_env2() public {
        audOut = true;
        _sdkForms("_env2_nocopy", 2);
    }

    /// Z24: the calls `runs/2026-12-22-zether-tax-local-chain.py` sends on a chain that enforces the transaction cap, the dearest
    /// tax mode with each fee mode. Opt-in: the script sets `ZTAX_LOCAL_CHAIN` (CI: contract-evm-pins).
    function test_localChain_publicFee() public {
        _localChain("public_fee", 0);
    }

    function test_localChain_hiddenFeeFloor() public {
        _localChain("hidden_fee_floor", 1);
    }

    function test_localChain_hiddenFeeRate() public {
        _localChain("hidden_fee_rate", 2);
    }

    function _localChain(string memory name, uint256 f) internal {
        vm.skip(!localChainOn());
        localChainCall(name, relayer, address(tok), _build(3, f, 0));
    }

    /// ABS-0008, state old -> new: each +97,920, the entry's auditor word (the token was created with bit 32).
    function test_twoLimits_perForm() public {
        _row(0, 0, 0, 3_583_003, 5_888_970);
        _row(0, 1, 0, 4_234_404, 7_847_370);
        _row(0, 2, 0, 5_988_395, 7_847_370);
        _row(1, 0, 0, 5_321_430, 5_888_970);
        _row(1, 1, 0, 5_988_272, 7_847_370);
        _row(1, 2, 0, 6_679_902, 7_847_370);
        _row(2, 0, 0, 4_470_365, 5_888_970);
        _row(2, 1, 0, 5_128_431, 7_847_370);
        _row(2, 2, 0, 6_907_195, 7_847_370);
        _row(3, 0, 0, 6_008_726, 5_888_970);
        _row(3, 1, 0, 6_679_434, 7_847_370);
        _row(3, 2, 0, 7_374_657, 7_847_370);
    }

    function test_twoLimits_envelopes() public {
        _row(2, 0, 1, 4_533_025, 8_754_660);
        _row(2, 1, 1, 5_191_378, 10_713_060);
        _row(3, 2, 2, 7_476_787, 13_295_700);
    }
}
