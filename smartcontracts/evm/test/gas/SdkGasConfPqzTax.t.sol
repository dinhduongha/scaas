// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {Vm} from "forge-std/Test.sol";
import {PqzTaxFixture} from "../as/confidential/PqzTaxFixture.sol";
import {IPayWithTaxSigned, payJson, T_ARGS} from "../as/confidential/PqzTax.t.sol";
import {PqzRegFixture} from "../as/confidential/PqzRegFixture.sol";
import {PqzFixture} from "../pqz/helpers/PqzFixture.sol";
import {PqzNamed, T_NAMED} from "../pqz/helpers/PqzNamed.sol";
import {noVerdict} from "../pqz/helpers/PqzVerdicts.sol";
import {GasBurner, RowBurner} from "../pqz/PqzStateGas.t.sol";
import {typedDigest} from "../zether/ZetherTyped.t.sol";
import {EnvKit} from "../helpers/EnvKit.sol";
import {nid} from "../helpers/Ids.sol";
import {SdkGasPqzFix} from "./SdkGasFixtures.sol";
import {SdkGasMeter, SdkGasMetered} from "./SdkGasMeter.sol";
import {GovernanceBits} from "../../src/governance/GovernanceBits.sol";
import {IFactoryToken} from "../../src/factory/IFactoryToken.sol";
import {MetaTxLib} from "../../src/common/MetaTxLib.sol";
import {IPqzToken} from "../../src/pqz/IPqzToken.sol";
import {IPqzTaxedPayment} from "../../src/pqz/IPqzTaxedPayment.sol";
import {PqzCore} from "../../src/pqz/PqzCore.sol";
import {PqzSet} from "../../src/pqz/PqzSet.sol";

/// What the rows of the two taxed payments of the kinds 12 and 13 share, the balance's here and the pool's
/// (`SdkGasPoolPqzTax.t.sol`): the token, a form's name, the meter, the pins of a form and of a part.
abstract contract SdkGasPqzTaxRows is PqzTaxFixture, SdkGasPqzFix, SdkGasMetered {
    struct Form {
        bool s;
        bool f;
        bool a;
    }

    struct Gas {
        uint256 regular;
        uint256 state;
    }

    /// A row costs op 16 or 17 its measured price (none on an opening token), and those were measured at the committed set alone
    /// (CTR-PQZ-0011): at another set there is no price and nothing is pinned, so every test here and in the pool's file skips.
    function setUp() public virtual override(PqzTaxFixture, SdkGasPqzFix) {
        if (!_sgPinned()) vm.skip(true, "no measured price of op 16 or 17 at this set");
        super.setUp();
        sgPk = PK;
        _sgUaSignerOn(address(reg));
        _use(_make("gas")); // on the registry as a deploy makes it
        _units();
    }

    function _fixtureSka() internal view virtual override(PqzFixture, SdkGasPqzFix) returns (address) {
        return super._fixtureSka();
    }

    function _sgPinned() internal pure override returns (bool) {
        return keccak256(bytes(PqzSet.NAME)) == keccak256("n2304-kmax4096");
    }

    /// The registry check's deny mask on the token.
    function _denylist() internal pure virtual override returns (bool) {
        return true;
    }

    /// `pqz_<entry>_`.
    function _entry() internal pure virtual returns (string memory);

    /// The envelope's signer holds the public units a fee is not taken from, as a holder does.
    function _units() internal {
        _pub(vm.addr(sgPk), 1_000);
    }

    function _variant() internal pure returns (string memory) {
        return _isWrapped() ? "_wrapped_reg" : "_normal_reg";
    }

    function _name(Form memory x) internal pure returns (string memory) {
        return string.concat("S", x.s ? "1" : "0", "F", x.f ? "1" : "0", "A", x.a ? "1" : "0");
    }

    /// Every mock the setup and the payments before a measured call need (a measurement cleared them).
    function _mocks() internal virtual {
        _mockSelfTest();
        _mockOp(1, 1);
        _mockOp(3, 1);
        _mockOp(16, 1);
        _mockMlDsa();
    }

    /// The execution gas of `cd` to the token by the meter, regular and state apart.
    function _metered(bytes memory cd) internal returns (uint256 regular, uint256 state) {
        if (address(sgMeter) == address(0)) sgMeter = new SdkGasMeter();
        vm.prank(SG_RELAYER);
        uint256 used = sgMeter.measure(address(tok), cd);
        Vm.Gas memory u = vm.lastFrameGas();
        assertGe(u.gasStateUsed, 0, "net state gas of a top-level call");
        state = uint256(int256(u.gasStateUsed));
        regular = used - SG_METER_CALL - state;
    }

    function _pinGas(string memory key, uint256 regular, uint256 state) internal {
        _pin(string.concat(key, "_regular"), regular);
        _pin(string.concat(key, "_state"), state);
        _pin(key, regular + state);
    }

    /// The row `g` with what `more` has over `less`, both measured in one state: the row is the larger of two.
    function _pinMore(string memory key, Gas memory g, Gas memory more, Gas memory less) internal {
        _pinGas(key, g.regular + _over(more.regular, less.regular), g.state + _over(more.state, less.state));
    }

    function _over(uint256 x, uint256 y) internal pure returns (uint256) {
        return x > y ? x - y : 0;
    }

    function _raise(Gas memory to, uint256 regular, uint256 state) internal pure {
        if (regular > to.regular) to.regular = regular;
        if (state > to.state) to.state = state;
    }

    function _part(string memory what, Gas memory g) internal {
        assertGt(g.regular + g.state, 0, string.concat(what, " costs something"));
        _pinGas(string.concat(_entry(), "part_", what, _variant()), g.regular, g.state);
    }
}

/// The `pqz` kind's taxed payment (`mtxConfidentialPayWithTax`, scaas-sdk spec §13.3, PTX-0041): the rows the SDK sums, one a form
/// `S<opening>F<hidden fee>A<auditor's copy>` and one a part a payment may have besides (`clients/scaas-sdk/src/tax/fit.rs`), at the
/// committed set. The enveloped entry, signed by the reference signer over the wallet's JSON, relayed; the token of kind 12 or 13 with
/// features 23, 33 and 34 and the registry check (`KYC`, the deny mask, nobody denied); every receiver holding nothing.
///
/// Stand-ins as `SdkGasConfPqzTest`'s: the `PQZ` precompile a `RowBurner` at op 16's row of the tree's own schedule
/// (`pqz-core/nethermind/chain/engine-pqz.json`) and the input charge, none on an opening token (its verdict, one native signature, in
/// its place); the buyer's ML-DSA-65 authorization a `GasBurner` at 151,718; the proof a filler of the length `R_TX_TAX` measured
/// for the form. An opening token's transaction stands on its calldata floor (EIP-7976), so every row is measured by the meter
/// (`SdkGasMetered`), held to the transaction's own figure on a form off the floor (`_meterControl`).
///
/// A form's row is the larger, regular and state apart, of two states of the buyer: never debited with one shield pending (the first
/// writes), and debited before with nothing pending (`acc` in its last blob). A part's row is what the part adds, the largest over the
/// forms and states here: `envelope` a sealed envelope, `reference` a sealed reference, `log` a `proofStore` of 1 at the longest proof
/// the verifier takes, `epoch` the records of an auditor on a token with an auditor list (the shared one, a listed one, a listed one
/// asked for), `memo` the memo of a token whose every payment is compact, `version` a first debit at key version 1 (its record's second
/// word), `credit` a pending credit of another's transfer folded, `materialised` an `acc` in state words, no hint.
abstract contract SdkGasConfPqzTaxBase is SdkGasPqzTaxRows {
    address internal constant LISTER = address(0xA0D);
    uint256 internal constant MAX_PROOF = 98_304;

    /// What a measured call has besides its form.
    struct With {
        uint8 envelopes;
        bool withRef;
        uint256 proof; // 0: the form's measured length
        bytes32 auditor; // 0: the shared one
        uint8 check;
        uint64 kv; // the key version the buyer pays at
    }

    /// the state the buyer is put into before a call: 0 as funded, 1 debited before and nothing pending, 2 with `sCredits` credits
    /// besides, 3 `acc` materialised and nothing pending
    uint8 internal sState;
    uint256 internal sCredits;
    bool internal sList;

    /// The token in force is `OFFCHAIN`, and what its forms' names end in (`offchain`, `offchainhash` where its record keeps the proof's
    /// hash alone and the call carries no proof); empty on a token without openings that asks the precompile, and on an opening
    /// token whose call carries the proof, which is `OFFCHAIN` always.
    bool internal tOff;
    string internal tTag;

    function _entry() internal pure virtual override returns (string memory) {
        return "pqz_mtxConfidentialPayWithTax_";
    }

    function _taxCfg() internal view virtual override returns (IFactoryToken.TokenConfig memory c) {
        c = super._taxCfg();
        if (sList) c.features |= uint256(1) << GovernanceBits.AUDITOR;
    }

    // ------------------------------------------------------------------ one call

    function _buyer() internal {
        if (sState == 0) return;
        if (sState == 1) {
            _land(_pay(tokOpens, false, true, 90));
        } else if (sState == 2) {
            _shieldTo(bob, 100);
            for (uint256 i; i < sCredits; ++i) {
                vm.roll(block.number + 1);
                _transfer(tok, bob, alice, 0, 7_000 + i, true);
            }
        } else {
            _roll(tok, alice, 1);
        }
        vm.roll(block.number + 1);
    }

    /// the token carries openings
    bool internal tokOpens;

    function _proofLen(Form memory x) internal pure virtual returns (uint256) {
        uint256[8] memory plen = [uint256(50_018), 50_679, 66_713, 67_935, 64_718, 65_467, 79_549, 80_602];
        return plen[(x.s ? 4 : 0) + (x.f ? 2 : 0) + (x.a ? 1 : 0)];
    }

    /// The proof of the call, none where the token's record keeps its hash alone.
    function _proofOf(Form memory x, With memory k) internal view returns (bytes memory) {
        if (pCarry == PqzCore.CARRY_HASH) return "";
        return new bytes(k.proof == 0 ? _proofLen(x) : k.proof);
    }

    /// The verdict of an `OFFCHAIN` token's verifier over `st` under `psid`.
    function _verdictT(bytes memory st, bytes memory proof, bytes32 psid)
        internal
        view
        returns (IPqzToken.PqzSignedVerdict memory)
    {
        IPqzToken.PqzVerdict memory y =
            _verdict(tok, st, proof.length == 0 ? bytes("the proof the verifier had") : proof);
        y.proofSystemId = psid;
        return _sign(tok, VKEY, y);
    }

    function _calldata(Form memory x, With memory k) internal virtual returns (bytes memory) {
        IPqzTaxedPayment.PqzPayWithTaxArgs memory t = _pay(x.s, x.f, x.a, 1);
        if (k.envelopes != 0) _envelopes(t, true, k.envelopes == 2);
        if (k.withRef) t.sealedRef = _blob(77, 80);
        if (k.kv != 0) (t.keyVersion, t.p) = (k.kv, tok.pqzAccount(alice, k.kv).pendingCount);
        bytes memory proof = _proofOf(x, k);
        MetaTxLib.UAEnvelope memory u = _sgE(0);
        bytes32 named = k.auditor == 0 ? PqzNamed.aud(address(tok), t) : k.auditor;
        IPqzToken.PqzSignedVerdict memory v = noVerdict();
        if (tOff) {
            bytes memory st = _tax().taxStatement(t, named, 0, k.check, _uaBindingOf(tok, u));
            v = _verdictT(st, proof, x.s ? PqzSet.PQZL_TAX_SPLIT_ID : PqzSet.PQZL_TAX_ID);
        }
        string memory who = string.concat(
            '"auditorUA":"', vm.toString(named), '","auditorKeyVersion":0,"auditorCheck":', vm.toString(k.check), ","
        );
        bytes32 d = typedDigest(
            address(tok),
            "UAPqzPayWithTax",
            _argFields(true, "PqzPayWithTaxArgs", T_NAMED),
            string.concat(",", T_ARGS),
            _msgOf(u, _argMsg(payJson(t), who, proof, ""))
        );
        return abi.encodeCall(
            IPayWithTaxSigned.mtxConfidentialPayWithTax, (u, t, named, 0, k.check, proof, _pqAuth(), "", _sgUaSig(d), v)
        );
    }

    /// The fixture's mocks out, the stand-ins and the registry's payment KEM records in.
    function _standIns(Form memory x, With memory k) internal {
        vm.clearMockedCalls();
        if (k.envelopes != 0) _kem(bob, 3, keccak256("kem0"));
        if (k.envelopes == 2) _kem(carol, 4, keccak256("kem1"));
        // an `OFFCHAIN` token never calls it
        vm.etch(PQZ, tOff ? bytes(hex"fe") : address(new RowBurner(_price(x.f, x.a))).code);
        vm.etch(ML65, address(new GasBurner(151_718 - 2_900)).code);
    }

    /// Op 16's price of the form with `S` = 0.
    function _price(bool f, bool a_) internal view virtual returns (uint256) {
        uint256 len = f
            ? (a_ ? PqzSet.STMT_TRANSFER_TAX_011 : PqzSet.STMT_TRANSFER_TAX_010)
            : (a_ ? PqzSet.STMT_TRANSFER_TAX_001 : PqzSet.STMT_TRANSFER_TAX_000);
        return _schedulePrice(16, PqzSet.PQZL_TAX_ID, len);
    }

    /// The execution gas of the form's call in the buyer's state in force, by the meter; everything else as before the call after it, this
    /// contract's memory too (a call's JSON is megabytes).
    function _exec(Form memory x, With memory k) internal returns (Gas memory g) {
        uint256 free;
        assembly ("memory-safe") { free := mload(0x40) }
        uint256 s = vm.snapshotState();
        _mocks();
        _buyer();
        bytes memory cd = _calldata(x, k);
        _standIns(x, k);
        (uint256 regular, uint256 state) = _metered(cd);
        vm.revertToState(s);
        // nothing above `free` is referenced again: every figure is on the stack
        assembly ("memory-safe") { mstore(0x40, free) }
        (g.regular, g.state) = (regular, state);
    }

    // ------------------------------------------------------------------ the forms

    /// The four forms of an opening token (`s`) or of one without: the row, a public fee's (where no fee is hidden) and a derived
    /// signer's.
    function _forms(bool s) internal {
        With memory k;
        for (uint256 i; i < 4; ++i) {
            Form memory x = Form(s, i & 2 != 0, i & 1 != 0);
            string memory v = string.concat(_name(x), tTag, _variant());
            Gas memory first = _exec(x, k);
            sState = 1;
            Gas memory g = _exec(x, k);
            sState = 0;
            _raise(g, first.regular, first.state);
            _pinGas(string.concat(_entry(), "fresh_", v), g.regular, g.state);
            if (!x.f) {
                sgFee = 1;
                Gas memory fee = _exec(x, k);
                sgFee = 0;
                _pinMore(string.concat(_entry(), "fee_", v), g, fee, first);
            }
            uint256 snap = vm.snapshotState();
            _sgUaFund(address(tok), vm.addr(sgPk), type(uint256).max);
            (sgKind, sgKeyData, sgSk) = (sgUaKind, sgUaKey, sgUaSk);
            Gas memory ua = _exec(x, k);
            vm.revertToState(snap);
            _pinMore(string.concat(_entry(), "ua_", v), g, ua, first);
        }
    }

    function test_sdkGas_pqzTaxForms() public {
        // `SG_METER_CALL` on this entry: a form off its calldata floor, the transaction's figure and the meter's
        uint256 s = vm.snapshotState();
        With memory k;
        Form memory x = Form(false, true, true);
        bytes memory cd = _calldata(x, k);
        _standIns(x, k);
        _meterControl(address(tok), cd);
        vm.revertToState(s);
        _forms(false);
    }

    function test_sdkGas_pqzTaxFormsOpening() public {
        _opens();
        _forms(true);
    }

    function _opens() internal {
        _offs(true);
    }

    /// A fresh `OFFCHAIN` token, with openings or without.
    ///
    /// Its id is in its address and so in what a signer signs: the secp256k1 verifier takes 20 gas more for a `v` of 28 than of 27, and
    /// another id moves about half of the `ua_` rows by it, in the files of this contract's children too.
    function _offs(bool open) internal {
        _useOffchain(open, open ? bytes32("gas-opening") : bytes32("gas-offchain"));
        (tOff, tokOpens) = (true, open);
        _units();
    }

    /// Without openings, the verdict in the precompile's place.
    function test_sdkGas_pqzTaxFormsOffchain() public {
        tTag = "offchain";
        _offs(false);
        _forms(false);
    }

    function test_sdkGas_pqzTaxFormsOffchainHash() public {
        (pCarry, tTag) = (PqzCore.CARRY_HASH, "offchainhash");
        _offs(false);
        _forms(false);
    }

    function test_sdkGas_pqzTaxFormsOpeningHash() public {
        (pCarry, tTag) = (PqzCore.CARRY_HASH, "offchainhash");
        _opens();
        _forms(true);
    }

    // ------------------------------------------------------------------ the parts

    function test_sdkGas_pqzTaxParts() public {
        Gas memory top;
        for (uint256 i; i < 4; ++i) {
            Form memory x = Form(false, i & 2 != 0, i & 1 != 0);
            With memory k;
            Gas memory before = _exec(x, k);
            for (uint8 e = 1; e < 3; ++e) {
                k.envelopes = e;
                Gas memory now_ = _exec(x, k);
                _raise(top, _over(now_.regular, before.regular), _over(now_.state, before.state));
                before = now_;
            }
        }
        _part("envelope", top);

        // a credit: the rise from none to the first, and from there to the window's largest, a credit
        With memory none;
        Form memory y = Form(false, true, true);
        top = Gas(0, 0);
        Gas memory g0 = _exec(y, none);
        (sState, sCredits) = (2, 1);
        Gas memory g1 = _exec(y, none);
        sCredits = 15; // with the shield, the 16 a debit folds
        Gas memory g15 = _exec(y, none);
        (sState, sCredits) = (0, 0);
        _raise(top, _over(g1.regular, g0.regular), _over(g1.state, g0.state));
        _raise(top, (_over(g15.regular, g1.regular) + 13) / 14, (_over(g15.state, g1.state) + 13) / 14);
        _part("credit", top);

        // `acc` in state words against either state of the form's row
        sState = 3;
        Gas memory m = _exec(y, none);
        sState = 1;
        Gas memory r = _exec(y, none);
        sState = 0;
        top = Gas(0, 0);
        _raise(top, _over(m.regular, g0.regular), 0);
        _raise(top, _over(m.regular, r.regular), 0);
        // the state words were written by the rollover: a debit writes none of them
        assertLe(m.state, g0.state, "materialised: no state of its own");
        _part("materialised", top);
    }

    function test_sdkGas_pqzTaxPartsOpening() public {
        _opens();
        Gas memory top;
        for (uint256 i; i < 4; ++i) {
            Form memory x = Form(true, i & 2 != 0, i & 1 != 0);
            With memory k;
            Gas memory before = _exec(x, k);
            k.withRef = true;
            Gas memory now_ = _exec(x, k);
            _raise(top, _over(now_.regular, before.regular), _over(now_.state, before.state));
        }
        _part("reference", top);
    }

    /// `proofStore` 1 against 0 at the longest proof, on the largest form without and with openings.
    function test_sdkGas_pqzTaxPartLog() public {
        Gas memory top;
        With memory k;
        k.proof = MAX_PROOF;
        for (uint256 i; i < 2; ++i) {
            Form memory x = Form(i == 1, true, true);
            if (i == 1) _opens();
            Gas memory off = _exec(x, k);
            _mocks(); // the measurement cleared them
            pStore = 1;
            _fresh(i == 1 ? bytes32("gas-log-opening") : bytes32("gas-log"));
            _units();
            Gas memory on = _exec(x, k);
            pStore = 0;
            _mocks();
            _raise(top, _over(on.regular, off.regular), _over(on.state, off.state));
        }
        _part("log", top);
    }

    /// A token whose every payment is compact (`disclosureMode` 1), which keeps the memo, against one whose none is: both forms' sizes.
    function test_sdkGas_pqzTaxPartMemo() public {
        Gas memory top;
        With memory k;
        for (uint256 i; i < 2; ++i) {
            Form memory x = Form(false, i == 1, true);
            Gas memory off = _exec(x, k);
            _mocks();
            dMode = 1;
            _fresh(i == 1 ? bytes32("gas-memo-fee") : bytes32("gas-memo"));
            _units();
            Gas memory on = _exec(x, k);
            dMode = 0;
            _mocks();
            _raise(top, _over(on.regular, off.regular), _over(on.state, off.state));
            _fresh(i == 1 ? bytes32("gas-plain-fee") : bytes32("gas-plain"));
            _units();
        }
        _part("memo", top);
    }

    /// The buyer's first debit at key version 1 against one at version 0, each over one shield.
    function test_sdkGas_pqzTaxPartVersion() public {
        Form memory x = Form(false, true, true);
        With memory k;
        Gas memory off = _exec(x, k);
        _mocks();
        bytes memory pop = hex"aa";
        reg.setPqzKey(alice, 1, _pk(91), keccak256(pop), _pqAuth());
        reg.storePqzPop(alice, 1, pop);
        // the fixture's own shield mirrors version 0
        _pub(address(this), FUND * SCALE);
        tok.mtxShield(alice, FUND);
        vm.roll(block.number + 1);
        k.kv = 1;
        assertEq(tok.pqzAccount(alice, 1).pendingCount, 1, "the entry is of the new version");
        Gas memory on = _exec(x, k);
        Gas memory top;
        _raise(top, _over(on.regular, off.regular), _over(on.state, off.state));
        _part("version", top);
    }

    /// An audited payment on a token with an auditor list against one without: the shared auditor, a listed one, a listed one the
    /// flag asks for (the sender's own).
    function test_sdkGas_pqzTaxPartAuditorList() public {
        Form memory x = Form(false, true, true);
        With memory k;
        Gas memory off = _exec(x, k);
        _mocks();
        sList = true;
        _fresh("gas-list");
        _units();
        bytes32 uid = EnvKit.codeUidOf(address(tok));
        vm.prank(ownerA);
        tok.grantRole(GovernanceBits.AUDITOR, nid(LISTER), uid);
        bytes32 a1 = _pqzUA(_pk(41), 41);
        vm.startPrank(LISTER);
        tok.enrolAuditorUA(a1, _pqAuth(), uid);
        tok.setUaAuditor(alice, a1, uid);
        vm.stopPrank();
        Gas memory top;
        Gas memory g = _exec(x, k);
        _raise(top, _over(g.regular, off.regular), _over(g.state, off.state));
        k.auditor = a1;
        for (uint8 c; c < 2; ++c) {
            k.check = c;
            g = _exec(x, k);
            _raise(top, _over(g.regular, off.regular), _over(g.state, off.state));
        }
        _part("epoch", top);
    }
}

contract SdkGasConfPqzTaxTest is SdkGasConfPqzTaxBase {
    function _isWrapped() internal pure override returns (bool) {
        return false;
    }
}

contract SdkGasConfPqzTaxWrappedTest is SdkGasConfPqzTaxBase {
    function _isWrapped() internal pure override returns (bool) {
        return true;
    }
}
