// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {MessageHashUtils} from "@openzeppelin/contracts/utils/cryptography/MessageHashUtils.sol";
import {PqzRegFixture} from "./PqzRegFixture.sol";
import {PqzOffchainBase} from "../../pqz/helpers/PqzOffchainBase.sol";
import {PqzNamedBase} from "../../merge/PqzPairs.t.sol";
import {noVerdict} from "../../pqz/helpers/PqzVerdicts.sol";
import {PQZ_UID} from "../../pqz/helpers/PqzRegistryBase.sol";
import {EnvKit} from "../../helpers/EnvKit.sol";
import {nid} from "../../helpers/Ids.sol";
import {Holder} from "../helpers/RegFixture.sol";
import {GovernanceBits} from "../../../src/governance/GovernanceBits.sol";
import {IFactoryToken} from "../../../src/factory/IFactoryToken.sol";
import {IOpenFactory} from "../../../src/factory/IOpenFactory.sol";
import {NormalPqzToken} from "../../../src/pqz/NormalPqzToken.sol";
import {WrappedPqzToken} from "../../../src/pqz/WrappedPqzToken.sol";
import {PqzCore} from "../../../src/pqz/PqzCore.sol";
import {PqzCt} from "../../../src/pqz/PqzCt.sol";
import {PqzSet} from "../../../src/pqz/PqzSet.sol";
import {PqzTaxLib} from "../../../src/pqz/PqzTaxLib.sol";
import {IPqzToken} from "../../../src/pqz/IPqzToken.sol";
import {IPqzTaxedPayment} from "../../../src/pqz/IPqzTaxedPayment.sol";
import {IConfidentialTax} from "../../../src/regulated/IRegulatedToken.sol";
import {IUARegistry} from "../../../src/ua/IUARegistry.sol";
import {PqzNamed} from "../../pqz/helpers/PqzNamed.sol";

using PqzNamed for NormalPqzToken;
using PqzNamed for IPqzToken;
using PqzNamed for IPqzTaxedPayment;

/// @notice The taxed confidential payment (spec 2026-12-22-pqz-taxed-payment.md §4, §5) on a token of kind 12 or 13 with
///         features 23, 33 and 34: class 1 `T1` 8 %, class 2 `T3` 5 units, `minAmt` 10, the fee floors (1 %, 0), the tax account
///         `carol`; the buyer `alice`, the seller `bob`, the fee payee `more[5]`. The forms are `(S, F, A)`: an opening token, a
///         fee leg, the auditor on. Expected bytes are assembled here from the arguments, never by the library's own
///         functions. `PQZ` op 16 answers 1 unless a test changes it. UNAUDITED.
abstract contract PqzTaxFixture is PqzRegFixture, PqzOffchainBase {
    bytes32 internal feeUA;
    address internal minter34;
    uint256 internal constant FUND = 1000;
    bytes16 internal constant SALT = bytes16(uint128(0x7A1));
    bytes32 internal constant OWN_TAG = keccak256("ownTag");
    bytes32 internal constant PAY_ID = keccak256("payId");
    bytes32 internal constant TAX_PURPOSE = keccak256("scaas.ua.purpose.pqz-tax-auth.v1");
    bytes32 internal constant TAX_TAG = keccak256("SCAAS-PQZ-OP-TRANSFER-TAX-V1");
    uint256 internal constant OPEN = 1_648; // an opening in state: ML-KEM-1024 ct 1,568, X25519 32, sealed seed 48

    function setUp() public virtual override {
        super.setUp();
        _mockOp(16, 1);
        (feeUA, minter34) = (more[5], address(new Holder()));
        vA = nid(vm.addr(VKEY));
        _use(_make("tax"));
    }

    // ------------------------------------------------------------------ tokens

    /// The settings of `_cfg` in force (`aMode`, `dMode`, `vMode`, `vOpening`, `vFee`, `pStore`), the regulated features and
    /// 23, 33, 34; `KYC` on `creg` when `kyc`.
    function _taxCfg() internal view virtual returns (IFactoryToken.TokenConfig memory c) {
        c = _regCfg();
        c.grantDelay = 0;
        c.features |= (uint256(1) << GovernanceBits.TAX) | (uint256(1) << GovernanceBits.RELAY_FEE_MIN)
            | (uint256(1) << GovernanceBits.TAX_ACCOUNT);
        c.reg.taxRecipient = nid(address(0x7A0));
    }

    function _make(bytes32 s) internal returns (address t) {
        t = factory.createToken(_kind(), 1, abi.encode(_taxCfg()), s);
        if (vMode == PqzCore.OFFCHAIN) {
            bytes32[5] memory us = [alice, bob, carol, aud, feeUA];
            for (uint256 i; i < 5; ++i) {
                _scoped(us[i], t, _spk(++keySeed), vOpening);
            }
        }
    }

    /// `tok` is `t`: the tax account, the classes, `minAmt`, the floors set at once (no notice), `alice` funded.
    function _use(address t) internal {
        (tok, w) = (NormalPqzToken(t), WrappedPqzToken(payable(t)));
        vm.mockCall(address(factory), abi.encodeCall(IOpenFactory.noticePeriod, ()), abi.encode(uint64(0)));
        bytes32 c = EnvKit.codeUidOf(t);
        bytes32 h = nid(minter34);
        vm.startPrank(ownerA);
        tok.grantRole(GovernanceBits.RELAY_FEE_MIN, h, c);
        tok.grantRole(GovernanceBits.TAX_ACCOUNT, h, c);
        vm.stopPrank();
        vm.startPrank(issuer);
        _t().setConfTaxAccount(carol, c);
        _t().setConfTaxClass(1, 1, 80_000, 0, false, 0, c);
        _t().setConfTaxClass(2, 3, 0, 0, false, 5, c);
        _t().setConfMinAmt(10, c);
        vm.stopPrank();
        vm.prank(minter34);
        _t().setConfFeeFloors(10_000, 0, c);
        _shieldTo(alice, FUND);
    }

    /// A fresh `OFFCHAIN` token (the opening when `s`), its verifier `vA`.
    function _useOffchain(bool s, bytes32 id) internal {
        (vMode, vUA, vOwnKey, vOpening) = (PqzCore.OFFCHAIN, vA, true, s);
        _fresh(id);
    }

    /// A fresh token of the settings in force; the client's mirror of `alice` starts again.
    function _fresh(bytes32 id) internal {
        delete pend[alice];
        delete accOf[alice];
        _use(_make(id));
    }

    function _t() internal view returns (IConfidentialTax) {
        return IConfidentialTax(address(tok));
    }

    function _tax() internal view returns (IPqzTaxedPayment) {
        return IPqzTaxedPayment(address(tok));
    }

    // ------------------------------------------------------------------ the arguments

    function _opening(uint256 seed) internal pure returns (IPqzToken.PqzOpening memory o) {
        (o.mlkemCt, o.x25519Eph, o.sealedSeed) = (_blob(seed, 1_568), keccak256(abi.encode(seed)), _blob(seed + 1, 48));
    }

    /// A payment of `alice` to `bob` in class 1 of the form `(s, f, a)`, every part from `seed`; no envelope, no reference.
    function _pay(bool s, bool f, bool a_, uint256 seed)
        internal
        view
        returns (IPqzTaxedPayment.PqzPayWithTaxArgs memory t)
    {
        seed = seed * 100;
        (t.p, t.validUntilBlock, t.fromUA) = (tok.pqzAccount(alice, 0).pendingCount, block.number + 50, alice);
        (t.salt, t.ownTag, t.payId) = (SALT, OWN_TAG, PAY_ID);
        (t.payee, t.taxAccount, t.taxClass) = (bob, carol, 1);
        (t.taxRateLo, t.taxRateHi, t.minAmt) = (80_000, 80_000, 10);
        (t.vFrom, t.uPay) = (_blob(seed + 1, PqzCt.V), _blob(seed + 2, PqzCt.PK));
        (t.vNet, t.vTax) = (_blob(seed + 3, PqzCt.V), _blob(seed + 4, PqzCt.V));
        if (a_) (t.vNetAuditor, t.vTaxAuditor) = (_blob(seed + 5, PqzCt.V), _blob(seed + 6, PqzCt.V));
        if (f) {
            (t.feePayee, t.feeRateLo) = (feeUA, 10_000);
            (t.uFee, t.vFee) = (_blob(seed + 7, PqzCt.PK), _blob(seed + 8, PqzCt.V));
            if (a_) t.vFeeAuditor = _blob(seed + 9, PqzCt.V);
        }
        if (s) {
            t.uFrom = _blob(seed + 10, PqzCt.PK);
            (t.openingPayee, t.openingTax) = (_opening(seed + 20), _opening(seed + 30));
            if (a_) t.openingAuditor = _opening(seed + 40);
            if (f) t.openingFeePayee = _opening(seed + 50);
            if (f && a_) t.openingFeeAuditor = _opening(seed + 60);
        }
        if (dMode == 1) t.sealedMemo = _slice(_blob(seed + 70, 160), 0, f ? 122 : 82);
    }

    /// `t` in class 2 (`T3`, 5 units): its four tax words are pairwise distinct, so a swap of two of them shows.
    function _class2(IPqzTaxedPayment.PqzPayWithTaxArgs memory t) internal pure {
        (t.taxClass, t.taxRateLo, t.taxFloor, t.taxRateHi, t.taxCap) = (2, 0, 5, 1_000_000, type(uint64).max);
    }

    function _envelopes(IPqzTaxedPayment.PqzPayWithTaxArgs memory t, bool e0, bool e1) internal {
        _kem(e0 ? t.payee : bytes32(0), 3, keccak256("kem0"));
        _kem(e1 ? t.taxAccount : bytes32(0), 4, keccak256("kem1"));
        if (e0) (t.envelopePayee, t.kemVersionPayee) = (_blob(901, 1_680), 3);
        if (e1) (t.envelopeTax, t.kemVersionTax) = (_blob(902, 1_680), 4);
    }

    /// The registry's payment KEM record of `ua`, family `pqz-pool`, at `version` (mocked).
    function _kem(bytes32 ua, uint64 version, bytes32 keyHash) internal {
        if (ua == 0) return;
        IUARegistry.KemKey memory k;
        vm.mockCall(
            address(reg),
            abi.encodeCall(IUARegistry.paymentKemAt, (ua, uint8(2), version)),
            abi.encode(k, keyHash, bytes(""))
        );
    }

    // ------------------------------------------------------------------ the call

    /// The verdict argument of `t` under `binding` (empty on a `PRECOMPILE` token).
    function _verdictOf(IPqzTaxedPayment.PqzPayWithTaxArgs memory t, bytes32 binding)
        internal
        view
        returns (IPqzToken.PqzSignedVerdict memory)
    {
        if (tok.pqzVerifyConfig().pqzVerifyMode != PqzCore.OFFCHAIN) return noVerdict();
        return _signTax(_tax().taxStatement(t, binding), _tax().proofSystemIdTax());
    }

    function _signTax(bytes memory st, bytes32 psid) internal view returns (IPqzToken.PqzSignedVerdict memory) {
        IPqzToken.PqzVerdict memory v = _verdict(tok, st, PROOF);
        v.proofSystemId = psid;
        return _sign(tok, VKEY, v);
    }

    function _land(IPqzTaxedPayment.PqzPayWithTaxArgs memory t) internal returns (bytes32 ref) {
        ref = _tax().mtxConfidentialPayWithTax(t, PROOF, _pqAuth(), "", _verdictOf(t, 0));
    }

    /// The payment is refused with `err` and nothing of the token moved; the arguments `ok` land after it on the same state.
    function _refused(IPqzTaxedPayment.PqzPayWithTaxArgs memory t, bytes memory err) internal {
        IPqzToken.PqzSignedVerdict memory v = noVerdict();
        IPqzTaxedPayment x = _tax();
        bytes32 before = _state();
        vm.expectRevert(err);
        x.mtxConfidentialPayWithTax(t, PROOF, _pqAuth(), "", v);
        assertEq(_state(), before, "nothing moved");
    }

    /// The token's words a payment writes.
    function _state() internal view returns (bytes32) {
        return keccak256(
            abi.encode(
                tok.pqzAccount(alice, 0),
                tok.pqzAccount(bob, 0),
                tok.pqzAccount(carol, 0),
                tok.pqzAccount(feeUA, 0),
                tok.totalShielded(),
                tok.balanceOf(address(this))
            )
        );
    }

    // ------------------------------------------------------------------ the expected bytes

    function _openRef(IPqzToken.PqzOpening memory o) internal pure returns (bytes memory) {
        return bytes.concat(o.mlkemCt, o.x25519Eph, o.sealedSeed);
    }

    function _envRef(IPqzTaxedPayment.PqzPayWithTaxArgs memory t) internal pure returns (bytes32) {
        if (t.sealedRef.length != 0) return keccak256(bytes.concat(hex"0102", t.sealedRef));
        (uint256 a0, uint256 a1) = (t.envelopePayee.length, t.envelopeTax.length);
        if (a0 + a1 == 0) return 0;
        return keccak256(
            bytes.concat(
                bytes1(uint8((a0 != 0 ? 1 : 0) + (a1 != 0 ? 1 : 0))),
                a0 == 0 ? bytes("") : bytes.concat(hex"00", t.envelopePayee, bytes8(t.kemVersionPayee)),
                a1 == 0 ? bytes("") : bytes.concat(hex"01", t.envelopeTax, bytes8(t.kemVersionTax))
            )
        );
    }

    function _memoRef(IPqzTaxedPayment.PqzPayWithTaxArgs memory t) internal view returns (bytes32) {
        bytes memory pre = bytes.concat(dMode == 1 ? bytes.concat(t.salt, t.sealedMemo) : bytes(""), t.ownTag);
        if (t.uFrom.length != 0) {
            pre = bytes.concat(
                pre,
                keccak256(
                    bytes.concat(
                        _openRefOr(t.openingPayee),
                        _openRefOr(t.openingTax),
                        _openRefOr(t.openingAuditor),
                        _openRefOr(t.openingFeePayee),
                        _openRefOr(t.openingFeeAuditor)
                    )
                )
            );
        }
        return keccak256(pre);
    }

    /// The key bytes `ua` is credited at on `tok`.
    function _keyOf(bytes32 ua) internal view returns (bytes memory) {
        address ptr;
        if (tok.pqzVerifyConfig().pqzVerifyMode == PqzCore.OFFCHAIN) (, ptr,,) = reg.pqzScopedKeyOf(ua, address(tok));
        else (, ptr,,) = reg.pqzKeyOf(ua);
        return _slice(ptr.code, 1, PqzCt.PK);
    }

    /// The statement of `t` (spec §4.3): 32 words and the body, from the arguments, the registry's keys and the client's mirror.
    function _stmtRef(IPqzTaxedPayment.PqzPayWithTaxArgs memory t, uint256 fee, bytes32 bindingWord)
        internal
        view
        returns (bytes memory)
    {
        bytes memory w1 = abi.encode(
            TAX_TAG,
            t.uFrom.length != 0 ? PqzSet.PQZL_TAX_SPLIT_ID : PqzSet.PQZL_TAX_ID,
            block.chainid,
            address(tok),
            address(reg),
            t.fromUA,
            uint256(0),
            t.beneficiaryUA,
            fee,
            uint256(0)
        );
        bytes memory w2 = abi.encode(
            uint256(0),
            uint256(tok.pqzAccount(alice, 0).sendCounter),
            uint256(t.p),
            t.validUntilBlock,
            uint256(t.vNetAuditor.length != 0 ? 1 : 0),
            t.shieldIn,
            PQZ_UID,
            bindingWord,
            uint256(uint128(t.salt)),
            _memoRef(t)
        );
        bytes memory b1 = abi.encode(t.payee, t.taxAccount, t.feePayee, t.taxRateLo, t.taxFloor, t.taxRateHi);
        bytes memory b2 = abi.encode(t.taxCap, t.minAmt, t.feeRateLo, t.feeFloor, t.payId, _envRef(t));
        return bytes.concat(w1, w2, b1, b2, _bodyRef(t));
    }

    function _bodyRef(IPqzTaxedPayment.PqzPayWithTaxArgs memory t) internal view returns (bytes memory) {
        bytes memory keys = bytes.concat(_keyOf(alice), _keyOf(t.payee), _keyOf(t.taxAccount));
        if (t.feePayee != 0) keys = bytes.concat(keys, _keyOf(t.feePayee));
        if (t.vNetAuditor.length != 0) keys = bytes.concat(keys, _keyOf(aud));
        bytes memory sigma = _sumRange(_acc(alice), alice, tok.pqzAccount(alice, 0).rolled, t.p, t.shieldIn);
        return bytes.concat(
            keys,
            sigma,
            bytes.concat(t.uPay, t.uFee, t.uFrom),
            bytes.concat(t.vNet, t.vTax, t.vFee, t.vFrom),
            bytes.concat(t.vNetAuditor, t.vTaxAuditor, t.vFeeAuditor)
        );
    }

    /// The version of the key `ua` is credited at on `tok`, from the registry.
    function _ver(bytes32 ua) internal view returns (uint64 v) {
        if (tok.pqzVerifyConfig().pqzVerifyMode == PqzCore.OFFCHAIN) (v,,,) = reg.pqzScopedKeyOf(ua, address(tok));
        else (v,,,) = reg.pqzKeyOf(ua);
    }

    /// PTX-0034's `R` and main blob, and the fee blob, from the arguments and the parties' current key versions.
    function _rRef(IPqzTaxedPayment.PqzPayWithTaxArgs memory t) internal pure returns (bytes memory) {
        bytes memory legs = bytes.concat(
            _packed(t.vNet),
            _packed(t.vNetAuditor),
            t.payee,
            _packed(t.vTax),
            _packed(t.vTaxAuditor),
            t.taxAccount,
            t.payId
        );
        return bytes.concat(
            bytes.concat(t.salt, _packed(t.uPay), legs),
            t.envelopePayee.length == 0 ? bytes("") : bytes.concat(t.envelopePayee, bytes8(t.kemVersionPayee)),
            t.envelopeTax.length == 0 ? bytes("") : bytes.concat(t.envelopeTax, bytes8(t.kemVersionTax)),
            t.sealedRef
        );
    }

    function _mainRef(IPqzTaxedPayment.PqzPayWithTaxArgs memory t) internal view returns (bytes memory) {
        bool a_ = t.vNetAuditor.length != 0;
        return bytes.concat(
            _rRef(t),
            _packed(t.uFrom),
            _packed(t.vFrom),
            bytes.concat(_openRefOr(t.openingPayee), _openRefOr(t.openingTax), _openRefOr(t.openingAuditor)),
            t.ownTag,
            bytes.concat(
                bytes8(_ver(t.payee)), bytes8(_ver(t.taxAccount)), a_ ? abi.encodePacked(_ver(aud)) : bytes("")
            ),
            _originRef(t),
            bytes1(a_ ? 3 : 2)
        );
    }

    function _feeRef(IPqzTaxedPayment.PqzPayWithTaxArgs memory t) internal view returns (bytes memory) {
        bool a_ = t.vFeeAuditor.length != 0;
        return bytes.concat(
            bytes.concat(_packed(t.uFee), _packed(t.vFee), _packed(t.vFeeAuditor), t.feePayee),
            _openRefOr(t.openingFeePayee),
            _openRefOr(t.openingFeeAuditor),
            bytes.concat(bytes8(_ver(t.feePayee)), a_ ? abi.encodePacked(_ver(aud)) : bytes("")),
            _originRef(t),
            bytes1(a_ ? 2 : 1)
        );
    }

    /// PFS-0003: the origin in both blobs of `t`, its sender's last payment.
    function _originRef(IPqzTaxedPayment.PqzPayWithTaxArgs memory t) internal view returns (bytes memory) {
        return abi.encodePacked(t.fromUA, tok.pqzAccount(t.fromUA, t.keyVersion).sendCounter - 1, uint8(1));
    }

    /// `_openRef`, empty for an absent opening (its X25519 word is no byte of state then).
    function _openRefOr(IPqzToken.PqzOpening memory o) internal pure returns (bytes memory) {
        return o.mlkemCt.length == 0 ? bytes("") : _openRef(o);
    }

    /// The code of an SSTORE2 pointer after its one-byte prefix.
    function _read(address ptr) internal view returns (bytes memory) {
        return _slice(ptr.code, 1, ptr.code.length - 1);
    }

    /// The digest of the buyer's `PqzTaxAuth` over statement `st`, class `cls`: the struct's words one by one.
    function _authRef(bytes memory st, uint8 cls) internal view returns (bytes32) {
        return _authRef(st, cls, 0, 0);
    }

    /// The same under the named auditor's key version `v` and the flag `check`.
    function _authRef(bytes memory st, uint8 cls, uint64 v, uint8 check) internal view returns (bytes32) {
        bytes memory words = abi.encodePacked(PqzTaxLib.TAX_AUTH_TYPEHASH, uint256(16), _slice(st, 0, 1_024));
        words = abi.encodePacked(words, uint256(cls), keccak256(_slice(st, 1_024, st.length - 1_024)), keccak256(PROOF));
        bool on = uint256(_wordOf(st, 14)) != 0; // `auditorOn`
        words = abi.encodePacked(words, PqzNamed.shared(address(tok), on), uint256(v), uint256(check));
        return MessageHashUtils.toTypedDataHash(_sepOf(address(tok)), keccak256(words));
    }

    // ------------------------------------------------------------------ shared with the pool's taxed payment

    /// The last pending slot of `ua`, in the ledger of its current key version, points at `(blob, uOff, vOff)`.
    function _slot(bytes32 ua, address blob, uint256 uOff, uint256 vOff) internal view {
        uint64 v = _ver(ua);
        uint256 x = tok.pqzPending(ua, v, tok.pqzAccount(ua, v).pendingCount - 1);
        assertEq(x, uint256(uint160(blob)) << 96 | uOff << 80 | vOff << 64 | block.number, "the credit's pending slot");
    }

    function _wordOf(bytes memory st, uint256 i) internal pure returns (bytes32) {
        return _word(st, 32 * i);
    }

    function _err(bytes4 sel) internal pure returns (bytes memory) {
        return abi.encodeWithSelector(sel);
    }

    function _err(bytes4 sel, bytes32 ua) internal pure returns (bytes memory) {
        return abi.encodeWithSelector(sel, ua);
    }

    function _bad(uint256 len) internal pure returns (bytes memory) {
        return abi.encodeWithSelector(IPqzToken.BadPayload.selector, len);
    }

    function _uid() internal view returns (bytes32) {
        return EnvKit.codeUidOf(address(tok));
    }

    function _retire(uint8 id) internal {
        bytes32 c = _uid();
        vm.prank(issuer);
        _t().retireConfTaxClass(id, c);
    }

    function _disc(bytes32 ref, uint256 leg, uint8 kind, uint256 kindWord, bytes memory body) internal view {
        _disc(ref, leg, kind, kindWord, body, 0);
    }

    /// The same at key version `v` of the leg's owner (kind 2: of the auditor).
    function _disc(bytes32 ref, uint256 leg, uint8 kind, uint256 kindWord, bytes memory body, uint64 v) internal view {
        bytes memory d = tok.disclosureStatement(ref, leg, 5, kind, v);
        assertEq(_wordOf(d, 6), ref);
        assertEq(uint256(_wordOf(d, 7)), 5);
        assertEq(uint256(_wordOf(d, 8)), kindWord, "the kind and the window");
        assertEq(_slice(d, 288, d.length - 288), body, "key, u, v");
    }

    /// The price of the row `(op, id, stmtLen)` in the schedule in force last of the node's own file, whose rows are the committed set's.
    function _schedulePrice(uint256 op, bytes32 id, uint256 stmtLen) internal view returns (uint256) {
        string memory j = vm.readFile("../../pqz-core/nethermind/chain/engine-pqz.json");
        uint256 last;
        while (vm.keyExistsJson(j, string.concat(".schedules[", vm.toString(last + 1), "]"))) ++last;
        string memory rows = string.concat(".schedules[", vm.toString(last), "].pqz[");
        for (uint256 i;; ++i) {
            string memory r = string.concat(rows, vm.toString(i), "]");
            try vm.parseJsonUint(j, string.concat(r, ".op")) returns (uint256 o) {
                if (o != op) continue;
            } catch {
                revert(
                    string.concat(
                        "engine-pqz.json: no price of op ", vm.toString(op), " at ", vm.toString(stmtLen), " bytes"
                    )
                );
            }
            if (vm.parseJsonUint(j, string.concat(r, ".stmtLen")) != stmtLen) continue;
            if (vm.parseJsonBytes32(j, string.concat(r, ".id")) != id) continue;
            return vm.parseJsonUint(j, string.concat(r, ".gas"));
        }
    }
}
