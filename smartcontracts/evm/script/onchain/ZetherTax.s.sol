// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {console} from "forge-std/Script.sol";
import {stdJson} from "forge-std/StdJson.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {MessageHashUtils} from "@openzeppelin/contracts/utils/cryptography/MessageHashUtils.sol";
import {ZetherPoolGroup} from "./ZetherPool.s.sol";
import {MetaTxLib} from "../../src/common/MetaTxLib.sol";
import {IFactoryToken} from "../../src/factory/IFactoryToken.sol";
import {GovernanceBits} from "../../src/governance/GovernanceBits.sol";
import {GovernanceRouter} from "../../src/governance/GovernanceRouter.sol";
import {GovernanceRouterTypes} from "../../src/governance/GovernanceRouterBase.sol";
import {IGovernance} from "../../src/governance/IGovernance.sol";
import {IMetaTx} from "../../src/metatx/IMetaTx.sol";
import {IConfidentialTax} from "../../src/regulated/IRegulatedToken.sol";
import {IUARegistry} from "../../src/ua/IUARegistry.sol";
import {UAKinds} from "../../src/ua/UAKinds.sol";
import {IZetherToken} from "../../src/zether/IZetherToken.sol";
import {IZetherTaxToken} from "../../src/zether/IZetherTaxToken.sol";
import {ZetherTypes} from "../../src/zether/ZetherTypes.sol";
import {IZetherPool} from "../../src/zether/pool/IZetherPool.sol";
import {IZetherPoolTax} from "../../src/zether/pool/IZetherPoolTax.sol";
import {IZetherPoolVerifier} from "../../src/zether/pool/IZetherPoolVerifier.sol";
import {ZetherPoolTypes} from "../../src/zether/pool/ZetherPoolTypes.sol";
import {ZetherKeys} from "../../test/zether/helpers/ZetherKeys.sol";

/// The signed overload alone, so `abi.encodeCall` can name it.
interface IZetherTaxSignedCall {
    function mtxConfidentialPayWithTax(
        MetaTxLib.UAEnvelope calldata e,
        IZetherTaxToken.ZetherTaxPay calldata t,
        bytes32 auditorUA,
        uint8 auditorCheck,
        bytes calldata proof,
        IUARegistry.UASig calldata auth
    ) external returns (bytes32);
}

/// @title The taxed payments of kinds 10 and 11 in the on-chain run: what both parts share. The tokens (bits 23, 33 and 34
///        beside the pool's configuration, the auditor user 2's key), their tax configuration by the direct setters with
///        every view read back, and the payment KEM keys an envelope names. Users: alice 0 the buyer, bob 1 the seller, carol 2
///        the auditor, 3 the token's tax account, 4 a hidden fee's payee, 5 the seller's own tax account.
/// @notice Class 1 is T1 8 %, class 2 T2 between 5 % and 10 %, class 3 T3 above 5 (retired at the end). `minAmt` 10, the
///         hidden fee at least 2. Test chains only. **UNAUDITED** contracts.
abstract contract ZetherTaxTokens is ZetherPoolGroup {
    using stdJson for string;

    uint256 internal constant TAX_USER = 3;
    uint256 internal constant FEE_USER = 4;
    uint256 internal constant OWN_TAX_USER = 5;
    uint64 internal constant KEM_PAYEE = 3; // the versions of `vectors/tax/envelope.json`'s two rows
    uint64 internal constant KEM_TAX = 4;
    uint8 internal constant KEM_FAMILY_ZETHER = 1;
    // a setter of a tax account asks the compliance registry last, and `RegulatedLib.regCall` refuses with less than
    // 55,793 gas left (`ComplianceRegistryGasStarved`): forge's limit, 1.3 times the gas used, does not always leave it
    // (160,287 failed, 169,734 landed). The most measured is 225,069 used, 280,862 with the rest: 1.7 times that here
    uint256 internal constant ACCOUNT_GAS = 500_000;

    uint256[N] internal pend; // what each user's `pending` on the current token must decrypt to

    /// Token `tag` of kind `k` under `c.conf`: the sender admin, issuer and the holder of bits 33 and 34.
    function _taxToken(uint8 k, IFactoryToken.TokenConfig memory c, string memory tag) internal returns (address p) {
        c.features = 1 << GovernanceBits.TAX | uint256(7) << 32;
        c.conf.auditorKey = ys[AUD_USER];
        (c.admin, c.roles.issuer) = (MetaTxLib.pad(me), MetaTxLib.pad(me));
        (c.reg.termsHash, c.reg.taxRecipient) = (keccak256("scaas.onchain.terms"), MetaTxLib.pad(me));
        p = _tokenWith(k, c, tag);
        delete pend;
        bytes32 w = _uidOf(p);
        for (uint8 b = 32; b < 35; ++b) {
            IGovernance(p).grantRole(b, MetaTxLib.pad(me), w);
        }
        _taxConfig(p, w);
        _taxRefusals(p, w);
    }

    function _taxConfig(address p, bytes32 w) private {
        IConfidentialTax c = IConfidentialTax(p);
        c.setConfTaxAccount{gas: ACCOUNT_GAS}(uas[TAX_USER], w);
        c.setConfTaxClass(1, 1, 80_000, 0, false, 0, w);
        c.setConfTaxClass(2, 2, 50_000, 100_000, true, 0, w);
        c.setConfTaxClass(3, 3, 0, 0, false, 5, w);
        c.setConfMinAmt(10, w);
        c.setConfFeeFloors(0, 2, w);
        require(c.confTaxAccount() == uas[TAX_USER] && c.taxAccountOf(uas[1]) == uas[TAX_USER], "confTaxAccount");
        IConfidentialTax.ConfTaxClass[] memory k = c.confTaxClasses();
        require(k.length == 3 && c.liveTaxClassCount() == 3, "confTaxClasses");
        require(keccak256(abi.encode(k[1])) == keccak256(abi.encode(c.confTaxClass(2))), "confTaxClass");
        require(k[0].terms.taxRateLo == 80_000 && k[0].terms.taxRateHi == 80_000, "class 1: T1");
        require(k[1].terms.taxRateLo == 50_000 && k[1].terms.taxRateHi == 100_000, "class 2: T2");
        require(k[2].terms.taxFloor == 5 && k[2].eta == 0, "class 3: T3");
        (uint64 m,,,) = c.confMinAmt();
        (uint32 r, uint64 f,,,,) = c.confFeeFloors();
        require(m == 10 && r == 0 && f == 2, "confMinAmt, confFeeFloors");
    }

    /// A refusal of each setter, beside the accepted call it changes in one argument.
    function _taxRefusals(address p, bytes32 w) private {
        _neg(
            p,
            abi.encodeCall(IConfidentialTax.setConfTaxClass, (17, 1, 80_000, 0, false, 0, w)),
            abi.encodeWithSelector(IConfidentialTax.ConfTaxClassUnknown.selector, uint8(17)),
            "negative setConfTaxClass: an id above 16"
        );
        _neg(
            p,
            abi.encodeCall(IConfidentialTax.retireConfTaxClass, (5, w)),
            abi.encodeWithSelector(IConfidentialTax.ConfTaxClassUnknown.selector, uint8(5)),
            "negative retireConfTaxClass: a class never added"
        );
        _neg(
            p,
            abi.encodeCall(IConfidentialTax.setConfTaxAccount, (uas[AUD_USER], w)),
            abi.encodeWithSelector(IConfidentialTax.TaxAccountInvalid.selector, uas[AUD_USER]),
            "negative setConfTaxAccount: the token's auditor"
        );
        _neg(
            p,
            abi.encodeCall(IConfidentialTax.setTaxAccountOf, (uas[1], uas[1], w)),
            abi.encodeWithSelector(IConfidentialTax.TaxAccountInvalid.selector, uas[1]),
            "negative setTaxAccountOf: the seller itself"
        );
        _neg(
            p,
            abi.encodeCall(IConfidentialTax.setConfMinAmt, (type(uint64).max, w)),
            abi.encodeWithSelector(IConfidentialTax.ConfTaxTermsInvalid.selector),
            "negative setConfMinAmt: above maxShielded"
        );
        _neg(
            p,
            abi.encodeCall(IConfidentialTax.setConfFeeFloors, (1, 2, w)),
            abi.encodeWithSelector(IConfidentialTax.FeeFloorInvalid.selector),
            "negative setConfFeeFloors: both floors"
        );
    }

    /// Class 3 retired (notice 0: at once), read back.
    function _retire3(address p) internal {
        IConfidentialTax c = IConfidentialTax(p);
        c.retireConfTaxClass(3, _uidOf(p));
        require(c.confTaxClass(3).retiresAt != 0, "retireConfTaxClass: the time");
    }

    function _tax2kem(uint256 i, string memory f) internal view returns (bytes memory) {
        return vm.readFile("../vectors/tax/envelope.json").readBytes(string.concat(".rows[", vm.toString(i), "].", f));
    }

    /// The seller's and the tax account's `zether-pool` payment KEM keys (the public test keys of `vectors/tax/envelope.json`),
    /// each signed by its Zether key; a version already there (the registry outlives a run) stays.
    function _kemKeys() internal {
        _kemKey(1, KEM_PAYEE, 0);
        _kemKey(TAX_USER, KEM_TAX, 1);
    }

    function _kemKey(uint256 u, uint64 version, uint256 row) private {
        bytes memory pk = _tax2kem(row, "kemPk"); // scheme ‖ mlkemEk (1568) ‖ x25519 (32)
        (, bytes32 have,) = reg.paymentKemAt(uas[u], KEM_FAMILY_ZETHER, version);
        if (have == 0) {
            IUARegistry.KemKey memory k = IUARegistry.KemKey(uint8(pk[0]), _cut(pk, 1, 1568), _w(pk, 1569));
            IUARegistry.UASig memory s;
            s.signature = ZetherKeys.schnorr(
                xs[u],
                reg.uaMessage(
                    UAKinds.ZETHER_BLS12381,
                    UAKinds.PURPOSE_PAYMENT_KEM,
                    UAKinds.paymentKemRecordDigest(uas[u], KEM_FAMILY_ZETHER, version, pk)
                ),
                true
            );
            reg.setPaymentKemKey(uas[u], KEM_FAMILY_ZETHER, version, k, s);
            (, have,) = reg.paymentKemAt(uas[u], KEM_FAMILY_ZETHER, version);
        }
        require(have == keccak256(pk), "the payment KEM key");
    }

    /// The state of token `p` when its payments are over, for the chain: every user's `accountState` (the ciphertexts the
    /// last `_expect` decrypted), the tax configuration, the public balances of the sender and the paid relayer.
    function _readsOf(address p) internal {
        for (uint256 i; i < N; ++i) {
            bytes memory d = abi.encodeCall(IZetherToken.accountState, (ZetherTypes.UA.wrap(uas[i])));
            _onChain(p, d, string.concat("accountState of user ", vm.toString(i)));
        }
        _onChain(p, abi.encodeCall(IConfidentialTax.confTaxAccount, ()), "confTaxAccount");
        _onChain(p, abi.encodeCall(IConfidentialTax.taxAccountOf, (uas[1])), "taxAccountOf the seller");
        _onChain(p, abi.encodeCall(IConfidentialTax.taxAccountOf, (uas[FEE_USER])), "taxAccountOf the fee's payee");
        _onChain(p, abi.encodeCall(IConfidentialTax.confTaxClass, (1)), "confTaxClass 1");
        _onChain(p, abi.encodeCall(IConfidentialTax.confTaxClass, (2)), "confTaxClass 2");
        _onChain(p, abi.encodeCall(IConfidentialTax.liveTaxClassCount, ()), "liveTaxClassCount");
        _onChain(p, abi.encodeCall(IConfidentialTax.confMinAmt, ()), "confMinAmt");
        _onChain(p, abi.encodeCall(IConfidentialTax.confFeeFloors, ()), "confFeeFloors");
        _onChain(p, abi.encodeCall(IERC20.balanceOf, (me)), "balanceOf the sender");
        _onChain(p, abi.encodeCall(IERC20.balanceOf, (vm.addr(PAYER_PK))), "balanceOf the paid relayer");
    }

    /// `a + b` on G1 (EIP-2537).
    function _add(IZetherToken.G1 memory a, IZetherToken.G1 memory b) internal view returns (IZetherToken.G1 memory) {
        (bool ok, bytes memory r) = address(0x0b).staticcall(bytes.concat(abi.encode(a), abi.encode(b)));
        require(ok && r.length == 128, "G1ADD");
        return _pt(r, 0);
    }

    /// The positive control of the negatives built from `data`: in the simulation the unchanged call lands on the state they
    /// meet; it is undone and never broadcast.
    function _control(address to, bytes memory data, string memory what) internal {
        vm.stopBroadcast();
        uint256 snap = vm.snapshotState();
        (bool ok,) = to.call(data);
        require(ok, string.concat("control refused: ", what));
        vm.revertToStateAndDelete(snap);
        vm.startBroadcast(pk_);
        console.log(string.concat("ok    control lands (simulated, not sent): ", what));
    }

    function _start() internal {
        uint256 pk = vm.envUint("PRIVATE_KEY");
        (me, pk_) = (vm.addr(pk), pk);
        netName = vm.envOr("NET", string("local"));
        _load();
        salt = keccak256(abi.encode("scaas.onchain.zethertax", _negFile(), block.number));
        if (vm.exists(_negFile())) vm.removeFile(_negFile());
    }

    /// The broadcast open, the users on the registry, the KEM keys, the relayer's gas.
    function _opened() internal {
        vm.startBroadcast(pk_);
        _register();
        _kemKeys();
        (bool ok,) = payable(vm.addr(PAYER_PK)).call{value: 0.2 ether}("");
        require(ok, "fund the relayer");
    }

    /// The six tax operations through the router on `p`, signed by the sender's native id, sent by the payer for fee 0: the
    /// values in force again, a class 4 added and retired, the hidden fee's payee's own tax account.
    function _routedConfig(address p) internal {
        GovernanceRouter gr = GovernanceRouter(dep.readAddress(".governance_router"));
        bytes32 w = _uidOf(p);
        MetaTxLib.UAEnvelope memory e;
        IUARegistry.UASig memory s;
        vm.stopBroadcast();
        (e, s) = _byMe(gr, GovernanceRouterTypes.UA_SET_CONF_TAX_ACCOUNT, abi.encode(p, uas[TAX_USER], w));
        vm.broadcast(PAYER_PK);
        gr.mtxSetConfTaxAccount{gas: ACCOUNT_GAS}(e, p, uas[TAX_USER], w, s);
        bytes memory a = abi.encode(p, uint8(4), uint8(1), uint32(10_000), uint32(0), false, uint64(0), w);
        (e, s) = _byMe(gr, GovernanceRouterTypes.UA_SET_CONF_TAX_CLASS, a);
        vm.broadcast(PAYER_PK);
        gr.mtxSetConfTaxClass(e, p, 4, 1, 10_000, 0, false, 0, w, s);
        require(IConfidentialTax(p).liveTaxClassCount() == 4, "router: class 4");
        (e, s) = _byMe(gr, GovernanceRouterTypes.UA_RETIRE_CONF_TAX_CLASS, abi.encode(p, uint8(4), w));
        vm.broadcast(PAYER_PK);
        gr.mtxRetireConfTaxClass(e, p, 4, w, s);
        (e, s) = _byMe(gr, GovernanceRouterTypes.UA_SET_CONF_MIN_AMT, abi.encode(p, uint64(10), w));
        vm.broadcast(PAYER_PK);
        gr.mtxSetConfMinAmt(e, p, 10, w, s);
        (e, s) = _byMe(gr, GovernanceRouterTypes.UA_SET_CONF_FEE_FLOORS, abi.encode(p, uint32(0), uint64(2), w));
        vm.broadcast(PAYER_PK);
        gr.mtxSetConfFeeFloors(e, p, 0, 2, w, s);
        a = abi.encode(p, uas[FEE_USER], uas[OWN_TAX_USER], w);
        (e, s) = _byMe(gr, GovernanceRouterTypes.UA_SET_TAX_ACCOUNT_OF, a);
        vm.broadcast(PAYER_PK);
        gr.mtxSetTaxAccountOf{gas: ACCOUNT_GAS}(e, p, uas[FEE_USER], uas[OWN_TAX_USER], w, s);
        require(IConfidentialTax(p).taxAccountOf(uas[FEE_USER]) == uas[OWN_TAX_USER], "router: a tax account");
        require(IConfidentialTax(p).liveTaxClassCount() == 3, "router: class 4 retired");
        vm.startBroadcast(pk_);
    }
}

/// @notice The group `zether`, its taxed part (`zether.sh` part `tax`): `mtxConfidentialPayWithTax` on kinds 10 and 11, the
///         proofs by the production builder (`zether-cli proveTax`) over the token's own statement (`taxStatement` equal to
///         the prover's). Four payments: direct, audited, both envelopes; direct, no auditor, a hidden fee leg; signed by
///         the payer and relayed for fee 0, audited; signed and relayed for `RELAY_FEE`, no auditor, the seller's own
///         tax account, a hidden fee leg. Every balance by decryption, the auditor's copies decrypted from the stored
///         record, `taxedEntry`, `payEnvelope`, `creditAt` read back. The negatives change one thing each in a fifth payment that
///         lands in the simulation and is never sent. Writes `deployments/onchain-<net>-zethertaxbalance.json`. **UNAUDITED.**
contract ZetherTaxBalance is ZetherTaxTokens {
    using stdJson for string;

    struct TaxIn {
        uint8 cls;
        uint64 net;
        uint64 tax;
        uint64 fee; // the hidden fee leg's, 0: no leg
        bool audited;
        bool envelopes;
        uint256 taxUser;
        bytes32 binding;
    }

    /// `UAZetherPayWithTax`'s members in order.
    struct Signed {
        bytes32 from;
        IZetherTaxToken.ZetherTaxPay args;
        bytes32 auditorUA;
        uint8 auditorCheck;
        bytes proof;
        uint256 batch;
        uint256 nonce;
        uint256 validUntil;
        uint32 mode;
        address relayer;
        uint256 fee;
        address feeRecipient;
    }

    uint256 internal acc0; // alice's `acc`

    function _negFile() internal view override returns (string memory) {
        return string.concat("deployments/onchain-", netName, "-zethertaxbalance-neg.txt");
    }

    function balance() external {
        _start();
        _opened();
        _payments(10);
        _payments(11);
        vm.stopBroadcast();
        vm.writeJson(bookJson, string.concat("deployments/onchain-", netName, "-zethertaxbalance.json"));
    }

    function _payments(uint8 k) internal {
        IFactoryToken.TokenConfig memory c;
        c.conf = _poolConf();
        c.conf.auditorMode = 2; // OPTIONAL: the payer names the auditor or none
        t = _taxToken(k, c, "tax balance");
        _routedConfig(t);
        acc0 = POOL_SHIELDED;
        IERC20(t).transfer(vm.addr(PAYER_PK), 100); // the payer's relay fee
        _direct(TaxIn(1, 500, 40, 0, true, true, TAX_USER, 0), "class 1, audited, both envelopes");
        _direct(TaxIn(2, 100, 7, 5, false, false, TAX_USER, 0), "class 2, no auditor, a hidden fee");
        _signed(TaxIn(3, 50, 5, 0, true, false, TAX_USER, 0), 0, "class 3, audited, relayed for fee 0");
        IConfidentialTax(t).setTaxAccountOf{gas: ACCOUNT_GAS}(uas[1], uas[OWN_TAX_USER], _uidOf(t));
        require(IConfidentialTax(t).taxAccountOf(uas[1]) == uas[OWN_TAX_USER], "taxAccountOf: the seller's own");
        _signed(TaxIn(1, 200, 16, 2, false, false, OWN_TAX_USER, 0), RELAY_FEE, "class 1, no auditor, relayed for 3");
        IConfidentialTax(t).setTaxAccountOf{gas: ACCOUNT_GAS}(uas[1], 0, _uidOf(t));
        require(IConfidentialTax(t).taxAccountOf(uas[1]) == uas[TAX_USER], "taxAccountOf: the default again");
        _retire3(t);
        _payNegatives();
        _readsOf(t);
        console.log(string.concat("ok    taxed balance payments, kind ", vm.toString(k)));
    }

    // ------------------------------------------------------------------ a payment

    function _qn(string memory k, uint256 v) private pure returns (string memory) {
        return _q(k, vm.toString(v));
    }

    function _party(string memory k, uint256 u, uint256 v) private view returns (string memory) {
        return string.concat(
            ',"',
            k,
            '":{',
            _q("ua", vm.toString(uas[u])),
            ",",
            _q("yTo", vm.toString(ys[u])),
            ",",
            _qn("amount", v),
            "}"
        );
    }

    /// The request of `zether-cli proveTax` for alice's payment `p`: her state, the words in force.
    function _taxReq(TaxIn memory p) private view returns (string memory r) {
        IZetherToken.AccountState memory st = IZetherToken(t).accountState(ZetherTypes.UA.wrap(uas[0]));
        r = string.concat("{", _key(0), ",", _qn("chainId", block.chainid));
        r = string.concat(r, ",", _q("chainUid", vm.toString(_uidOf(t))), ",", _q("token", vm.toString(t)));
        r = string.concat(r, ",", _qn("sendCounter", st.sendCounter), ",", _qn("accSeq", st.accSeq));
        r = string.concat(r, ",", _qn("validUntilBlock", block.number + 100_000), ',"acc":{');
        r = string.concat(r, _q("C", vm.toString(st.accC)), ",", _q("D", vm.toString(st.accD)), "}");
        r = string.concat(r, ",", _qn("balance", acc0), ',"taxClass":', vm.toString(p.cls), _terms(p));
        r = string.concat(r, _party("net", 1, p.net), _party("tax", p.taxUser, p.tax));
        if (p.fee != 0) r = string.concat(r, _party("relayFee", FEE_USER, p.fee));
        if (p.binding != 0) r = string.concat(r, ",", _q("envelopeBinding", vm.toString(p.binding)));
        r = string.concat(r, ",", _q("tokenAuditor", vm.toString(ys[AUD_USER])));
        r = string.concat(r, ',"auditor":', p.audited ? "true" : "false");
        if (p.audited) r = string.concat(r, ",", _q("auditorUA", vm.toString(uas[AUD_USER])), ',"auditorCheck":0');
        r = string.concat(r, ",", _q("payId", vm.toString(_payId(p))), p.envelopes ? _sealed() : "", "}");
    }

    function _terms(TaxIn memory p) private view returns (string memory r) {
        IConfidentialTax.TaxTerms memory w = IConfidentialTax(t).confTaxClass(p.cls).terms;
        (uint64 m,,,) = IConfidentialTax(t).confMinAmt();
        (uint32 rate, uint64 floor,,,,) = IConfidentialTax(t).confFeeFloors();
        if (p.fee == 0) (rate, floor) = (0, 0);
        r = string.concat(',"terms":{', _qn("taxRateLo", w.taxRateLo), ",", _qn("taxFloor", w.taxFloor));
        r = string.concat(r, ",", _qn("taxRateHi", w.taxRateHi), ",", _qn("taxCap", w.taxCap), ",", _qn("minAmt", m));
        r = string.concat(r, ",", _qn("feeRateLo", rate), ",", _qn("feeFloor", floor), "}");
    }

    /// The reference and the two envelopes' keys (`vectors/tax/envelope.json`).
    function _sealed() private view returns (string memory r) {
        r = string.concat(',"reference":{', _q("salt", vm.toString(_tax2kem(0, "salt"))));
        r = string.concat(r, ",", _q("payNo", vm.toString(_tax2kem(0, "payNo"))), '},"envelopes":[');
        r = string.concat(r, '{"role":0,', _qn("kemVersion", KEM_PAYEE), ",");
        r = string.concat(r, _q("kemPk", vm.toString(_tax2kem(0, "kemPk"))), '},{"role":1,');
        r = string.concat(r, _qn("kemVersion", KEM_TAX), ",", _q("kemPk", vm.toString(_tax2kem(1, "kemPk"))), "}]");
    }

    function _payId(TaxIn memory p) private view returns (bytes32) {
        return p.envelopes ? _w(_tax2kem(0, "payId"), 0) : bytes32(0);
    }

    /// `p` proved: the call's parameters from the builder's answer, its statement equal to the token's view.
    function _proveTax(TaxIn memory p) private returns (IZetherTaxToken.ZetherTaxPay memory x, bytes memory proof) {
        string memory out = _cli("proveTax", _taxReq(p));
        IZetherToken.AccountState memory st = IZetherToken(t).accountState(ZetherTypes.UA.wrap(uas[0]));
        (x.accSeq, x.sendCounter) = (uint64(st.accSeq), uint64(st.sendCounter));
        (x.validUntilBlock, x.taxClass, x.payId) = (block.number + 100_000, p.cls, _payId(p));
        _words(x, p);
        _points(x, p, out);
        proof = out.readBytes(".proof");
        require(
            keccak256(IZetherTaxToken(t).taxStatement(x, _audUA(p), 0, p.binding))
                == keccak256(out.readBytes(".statement")),
            "taxStatement: not the prover's statement"
        );
    }

    function _audUA(TaxIn memory p) private view returns (bytes32) {
        return p.audited ? uas[AUD_USER] : bytes32(0);
    }

    function _words(IZetherTaxToken.ZetherTaxPay memory x, TaxIn memory p) private view {
        IConfidentialTax.TaxTerms memory w = IConfidentialTax(t).confTaxClass(p.cls).terms;
        (x.taxRateLo, x.taxFloor, x.taxRateHi, x.taxCap) = (w.taxRateLo, w.taxFloor, w.taxRateHi, w.taxCap);
        (x.minAmt,,,) = IConfidentialTax(t).confMinAmt();
        if (p.fee != 0) (x.feeRateLo, x.feeFloor,,,,) = IConfidentialTax(t).confFeeFloors();
    }

    function _points(IZetherTaxToken.ZetherTaxPay memory x, TaxIn memory p, string memory out) private view {
        bytes memory memo = out.readBytes(".memo"); // salt ‖ sealedMemo
        (x.salt, x.sealedMemo) = (bytes16(_w(memo, 0)), _cut(memo, 16, memo.length - 16));
        x.yFrom = _pt(ys[0], 0);
        (x.dOut, x.cDeb) = (_g1(out, ".dOut"), _g1(out, ".cDeb"));
        (x.net, x.tax) = (_outLeg(out, 0), _outLeg(out, 1));
        if (p.fee != 0) x.relayFee = _outLeg(out, 2);
        if (!p.envelopes) return;
        (x.envelopePayee, x.kemVersionPayee) = (out.readBytes(".envelopes[0].envelope"), KEM_PAYEE);
        (x.envelopeTax, x.kemVersionTax) = (out.readBytes(".envelopes[1].envelope"), KEM_TAX);
    }

    function _outLeg(string memory out, uint256 j) private pure returns (IZetherToken.ZetherLeg memory) {
        string memory at = string.concat(".legs[", vm.toString(j), "].");
        return IZetherToken.ZetherLeg(
            _g1(out, string.concat(at, "yTo")),
            _g1(out, string.concat(at, "cOut")),
            _g1(out, string.concat(at, "cAud")),
            _g1(out, string.concat(at, "dAud"))
        );
    }

    function _direct(TaxIn memory p, string memory what) private {
        (IZetherTaxToken.ZetherTaxPay memory x, bytes memory proof) = _proveTax(p);
        bytes32 ref = IZetherTaxToken(t).mtxConfidentialPayWithTax(x, _audUA(p), 0, proof);
        _paid(p, x, ref, what);
    }

    /// `p` under the payer's envelope of fee `fee`, signed over the typed `UAZetherPayWithTax`, sent by the deployer.
    function _signed(TaxIn memory p, uint256 fee, string memory what) private {
        MetaTxLib.UAMetaTransaction memory m = _envelope();
        m.fee = fee;
        _bindingOf(m); // the three computations of the binding agree
        p.binding = IZetherToken(t).envelopeBinding(m);
        (IZetherTaxToken.ZetherTaxPay memory x, bytes memory proof) = _proveTax(p);
        Signed memory s = _typedPay(p, m, x, proof);
        bytes memory data = _withSig(s, _signature(s));
        uint256 pub = IERC20(t).balanceOf(me);
        (bool ok, bytes memory ret) = t.call(data);
        require(ok, string.concat(what, ": reverted"));
        require(IERC20(t).balanceOf(me) == pub + fee, string.concat(what, ": the relayer's fee"));
        _paid(p, x, abi.decode(ret, (bytes32)), what);
        if (fee != 0) return;
        (s.batch, s.nonce) = (9, 0); // a batch no payment uses: the nonce is good when the negative is called
        _neg(
            t,
            _withSig(s, new bytes(65)),
            abi.encodeWithSelector(IMetaTx.MetaTxBadSignature.selector),
            "negative taxed payment: the envelope's signature is empty words"
        );
    }

    function _typedPay(
        TaxIn memory p,
        MetaTxLib.UAMetaTransaction memory m,
        IZetherTaxToken.ZetherTaxPay memory x,
        bytes memory proof
    ) private view returns (Signed memory s) {
        (s.from, s.args, s.auditorUA, s.proof) = (m.from, x, _audUA(p), proof);
        (s.batch, s.nonce, s.validUntil, s.mode) = (m.batch, m.nonce, m.validUntil, m.mode);
        (s.relayer, s.fee, s.feeRecipient) = (m.relayer, m.fee, m.feeRecipient);
    }

    /// The payer's signature over the typed `UAZetherPayWithTax`.
    function _signature(Signed memory s) private view returns (bytes memory) {
        string memory types =
            vm.readFile("../vectors/typed/typed_ops.json").readString(".ops.UAZetherPayWithTax.typeString");
        (bytes32 sep,) = _separator(t);
        bytes32 d = MessageHashUtils.toTypedDataHash(sep, vm.eip712HashStruct(types, abi.encode(s)));
        (uint8 v, bytes32 r, bytes32 q) = vm.sign(PAYER_PK, d);
        return abi.encodePacked(r, q, v);
    }

    function _withSig(Signed memory s, bytes memory sig) private pure returns (bytes memory) {
        MetaTxLib.UAEnvelope memory e;
        (e.from, e.batch, e.nonce, e.validUntil) = (s.from, s.batch, s.nonce, s.validUntil);
        (e.mode, e.relayer, e.fee, e.feeRecipient) = (s.mode, s.relayer, s.fee, s.feeRecipient);
        IUARegistry.UASig memory a;
        a.signature = sig;
        return abi.encodeCall(
            IZetherTaxSignedCall.mtxConfidentialPayWithTax, (e, s.args, s.auditorUA, s.auditorCheck, s.proof, a)
        );
    }

    // ------------------------------------------------------------------ what a payment left

    function _paid(TaxIn memory p, IZetherTaxToken.ZetherTaxPay memory x, bytes32 ref, string memory what) private {
        acc0 -= uint256(p.net) + p.tax + p.fee;
        pend[1] += p.net;
        pend[p.taxUser] += p.tax;
        pend[FEE_USER] += p.fee;
        _expect(t, 0, acc0, 0, string.concat("taxed payment (", what, "): the buyer"));
        _expect(t, 1, 0, pend[1], "  the seller");
        _expect(t, p.taxUser, 0, pend[p.taxUser], "  the tax account");
        if (p.fee != 0) _expect(t, FEE_USER, 0, pend[FEE_USER], "  the hidden fee's payee");
        IZetherTaxToken.TaxedEntry memory e = IZetherTaxToken(t).taxedEntry(ref);
        require(e.fromUA == uas[0] && e.sendCounter == x.sendCounter && e.taxClass == p.cls, "taxedEntry");
        require(e.feeLeg == (p.fee != 0) && e.auditorOn == p.audited && e.payId == x.payId, "taxedEntry: the flags");
        _envelopesOf(p, x, ref);
        _creditIndex(1, ref);
        _creditIndex(p.taxUser, ref);
        if (p.fee != 0) _creditIndex(FEE_USER, ref);
        _copies(p, ref);
        _onChain(t, abi.encodeCall(IZetherTaxToken.taxedEntry, (ref)), string.concat("taxedEntry: ", what));
        _onChain(t, abi.encodeCall(IZetherToken.transferEntry, (ref)), string.concat("transferEntry: ", what));
        _onChain(t, abi.encodeCall(IZetherTaxToken.payEnvelope, (ref, 0)), string.concat("payEnvelope 0: ", what));
        _onChain(t, abi.encodeCall(IZetherTaxToken.payEnvelope, (ref, 1)), string.concat("payEnvelope 1: ", what));
    }

    function _envelopesOf(TaxIn memory p, IZetherTaxToken.ZetherTaxPay memory x, bytes32 ref) private view {
        (bytes memory e0, uint64 v0) = IZetherTaxToken(t).payEnvelope(ref, 0);
        (bytes memory e1, uint64 v1) = IZetherTaxToken(t).payEnvelope(ref, 1);
        require(keccak256(e0) == keccak256(x.envelopePayee) && keccak256(e1) == keccak256(x.envelopeTax), "payEnvelope");
        require(v0 == (p.envelopes ? KEM_PAYEE : 0) && v1 == (p.envelopes ? KEM_TAX : 0), "payEnvelope: the versions");
    }

    function _creditIndex(uint256 u, bytes32 ref) private {
        uint64 seq = uint64(IZetherToken(t).accountState(ZetherTypes.UA.wrap(uas[u])).pendingSeq);
        require(IZetherToken(t).creditAt(ZetherTypes.UA.wrap(uas[u]), seq) == ref, "creditAt");
        _onChain(t, abi.encodeCall(IZetherToken.creditAt, (ZetherTypes.UA.wrap(uas[u]), seq)), "creditAt");
    }

    /// The auditor's copies decrypted from the stored record (`salt ‖ (yTo ‖ C_out ‖ D_out ‖ C_aud ‖ D_aud) per leg`).
    function _copies(TaxIn memory p, bytes32 ref) private {
        bytes memory r = IZetherToken(t).transferEntry(ref);
        require(r.length == 16 + 640 * (p.fee == 0 ? 2 : 3), "the record's length");
        uint256[2] memory want = [uint256(p.net), p.tax];
        for (uint256 j; j < 2; ++j) {
            bytes memory c = _cut(r, 16 + 640 * j + 384, 128);
            if (!p.audited) {
                require(keccak256(c) == keccak256(new bytes(128)), "a copy without an auditor");
                continue;
            }
            require(_decrypt(AUD_USER, c, _cut(r, 16 + 640 * j + 512, 128)) == want[j], "the auditor's copy");
        }
    }

    // ------------------------------------------------------------------ the negatives

    function _refuse(IZetherTaxToken.ZetherTaxPay memory x, bytes memory proof, bytes memory err, string memory what)
        private
    {
        _neg(t, _call(x, proof), err, string.concat("negative taxed payment: ", what));
    }

    function _call(IZetherTaxToken.ZetherTaxPay memory x, bytes memory proof) private view returns (bytes memory) {
        return abi.encodeCall(IZetherTaxToken.mtxConfidentialPayWithTax, (x, uas[AUD_USER], 0, proof));
    }

    function _same(IZetherTaxToken.ZetherTaxPay memory x) private pure returns (IZetherTaxToken.ZetherTaxPay memory) {
        return abi.decode(abi.encode(x), (IZetherTaxToken.ZetherTaxPay));
    }

    /// One change each in a fifth payment (class 1, audited, a hidden fee, both envelopes) that lands unchanged.
    function _payNegatives() private {
        (IZetherTaxToken.ZetherTaxPay memory x, bytes memory proof) =
            _proveTax(TaxIn(1, 100, 8, 2, true, true, TAX_USER, 0));
        _control(t, _call(x, proof), "the fifth taxed payment");
        IZetherTaxToken.ZetherTaxPay memory y = _same(x);
        y.tax.cOut = _add(x.tax.cOut, x.net.cOut);
        _refuse(y, proof, abi.encodeWithSelector(IZetherToken.ProofRejected.selector), "a wrong tax amount");
        y = _same(x);
        --y.taxRateLo;
        _refuse(y, proof, abi.encodeWithSelector(IConfidentialTax.TaxTermsMismatch.selector), "a lower tax rate");
        y = _same(x);
        --y.feeFloor;
        _refuse(y, proof, abi.encodeWithSelector(IConfidentialTax.FeeFloorMismatch.selector), "a lower fee floor");
        y = _same(x);
        y.tax.yTo = _pt(ys[OWN_TAX_USER], 0);
        _refuse(
            y,
            proof,
            abi.encodeWithSelector(IConfidentialTax.TaxAccountMismatch.selector, uas[TAX_USER], uas[OWN_TAX_USER]),
            "another tax account"
        );
        y = _same(x);
        (y.taxClass, y.taxRateLo, y.taxFloor, y.taxRateHi, y.taxCap) = (3, 0, 5, 0, 0);
        _refuse(
            y, proof, abi.encodeWithSelector(IConfidentialTax.ConfTaxClassRetired.selector, uint8(3)), "a retired class"
        );
        y = _same(x);
        y.payId = 0;
        _refuse(
            y,
            proof,
            abi.encodeWithSelector(IZetherTaxToken.PayEnvelopeWithoutPayId.selector),
            "envelopes without a payId"
        );
        y = _same(x);
        ++y.kemVersionPayee;
        _refuse(
            y,
            proof,
            abi.encodeWithSelector(IZetherTaxToken.PayEnvelopeNoKey.selector, uas[1], KEM_PAYEE + 1),
            "an envelope to a KEM version the registry has not"
        );
        y = _same(x);
        --y.sendCounter;
        _refuse(
            y,
            proof,
            abi.encodeWithSelector(
                IZetherToken.StaleSendCounter.selector, uint256(x.sendCounter), uint256(y.sendCounter)
            ),
            "a replay's send counter"
        );
    }
}

/// @notice The group `zetherpool`, its taxed part (`zetherpool.sh` after `pool()`): `mtxPoolPayWithTax` on kinds 10 and 11,
///         every proof under the release keys (`zether-pool-vectors release taxes`). Token `U` (circuit 8, the auditor
///         `OPTIONAL`): a payment through a paid relayer (fee 5) with the auditor's copies, a hidden fee leg and both
///         envelopes; one relayed for fee 0, without an auditor. Token `V` (circuit 15: `CREATOR`, `CHAIN_DERIVED`, the auditor
///         link, the auditor `FULL`): one through the paid relayer. Every credit by decryption, the copies decrypted from the
///         stored record, `poolTaxed`, `poolTaxedSpends` and the nullifier records read back. The negatives change one
///         thing each in a further payment of the token that lands in the simulation and is never sent. Writes
///         `deployments/onchain-<net>-zetherpooltax.json`. **UNAUDITED.**
contract ZetherTaxPool is ZetherTaxTokens {
    using stdJson for string;

    uint256 internal constant RHO_T = 0x900; // the notes of the current token: RHO_T + leaf

    struct PoolTaxIn {
        uint8 cls;
        uint32 index;
        uint64 net;
        uint64 tax;
        uint64 hiddenFee; // 0: no fee leg
        bool copies;
        bool envelopes;
        bool relayed; // by the payer's key for the fee `RFEE`
    }

    struct PoolTaxCall {
        ZetherPoolTypes.ZetherPoolPayWithTax p;
        ZetherPoolTypes.ZetherPoolTaxCredit credit;
        ZetherPoolTypes.ZetherPoolTaxSigma sigma;
        ZetherPoolTypes.ZetherPoolAuditorLink link;
        bytes ranges;
        bytes envelopePayee;
        bytes envelopeTax;
        bytes splitMemo;
        bytes proof;
    }

    bool internal dear; // circuit 15
    bytes32[] internal labels; // of the current token's deposits, by leaf

    function _negFile() internal view override returns (string memory) {
        return string.concat("deployments/onchain-", netName, "-zetherpooltax-neg.txt");
    }

    function taxed() external {
        _start();
        _poolProofsInit(cli);
        _opened();
        _plain(10);
        _plain(11);
        _linked(10);
        _linked(11);
        vm.stopBroadcast();
        _poolProofsDone();
        vm.writeJson(bookJson, string.concat("deployments/onchain-", netName, "-zetherpooltax.json"));
    }

    // ------------------------------------------------------------------ the tokens

    function _made(uint8 k, bool dear_, string memory tag) private {
        IFactoryToken.TokenConfig memory c;
        c.conf = _poolConf();
        c.conf.auditorMode = dear_ ? 1 : 2; // FULL, else OPTIONAL
        if (dear_) {
            (c.conf.zetherPool.ragequitMode, c.conf.zetherPool.associationMode) = (1, 1);
            c.conf.zetherPool.auditorLink = true;
        }
        pt = _taxToken(k, c, tag);
        dear = dear_;
        delete labels;
        uint64 vub = uint64(block.number + 100_000);
        bytes32 d = MetaTxLib.pad(me);
        for (uint64 i; i < 3; ++i) {
            (bool ok,) = pt.call(_publicCall(RHO_T + i, vub));
            require(ok, "public deposit");
            labels.push(_labelOf(pt, d, 2, i));
        }
    }

    /// Token `U`.
    function _plain(uint8 k) private {
        _made(k, false, "U");
        PoolTaxCall memory a = _pay(PoolTaxIn(1, 0, 600, 48, 5, true, true, true), "relayed, audited, a hidden fee");
        _pay(PoolTaxIn(2, 1, 600, 60, 0, false, false, false), "relayed for fee 0, no auditor");
        _pages(a.p.nullifier, 2);
        _retire3(pt);
        PoolTaxCall memory c = _provePay(PoolTaxIn(1, 2, 600, 48, 5, true, true, false));
        _control(pt, _payData(c), "the third taxed pool payment");
        _refuse(_payData(a), abi.encodeWithSelector(IZetherPool.NullifierSpent.selector), "a replay (NullifierSpent)");
        _termNegatives(c);
        _proofNegatives(c);
        _poolReads();
        console.log(string.concat("ok    taxed pool payments U, kind ", vm.toString(k)));
    }

    /// Token `V`.
    function _linked(uint8 k) private {
        _made(k, true, "V");
        PoolTaxCall memory a = _pay(PoolTaxIn(1, 0, 600, 48, 5, true, false, true), "circuit 15, relayed, audited");
        _linkRecord(a.p.nullifier, a.link);
        PoolTaxCall memory c = _provePay(PoolTaxIn(1, 1, 600, 48, 5, true, false, false));
        _control(pt, _payData(c), "the second taxed payment on the linked pool");
        PoolTaxCall memory y = _same(c);
        delete y.link;
        _refuse(_payData(y), abi.encodeWithSelector(IZetherPool.AuditorLinkRequired.selector), "no auditor link");
        y = _same(c);
        delete y.credit.tax.cA;
        delete y.credit.tax.dA;
        _refuse(_payData(y), abi.encodeWithSelector(IZetherPool.PoolAuditorCopy.selector), "no copy of the tax leg");
        y = _same(c);
        y.p.aspRoot = bytes32(uint256(1));
        _refuse(_payData(y), abi.encodeWithSelector(IZetherPool.UnknownAspRoot.selector), "an unknown ASP root");
        _onChain(pt, abi.encodeCall(IZetherPool.poolAuditorLink, (a.p.nullifier)), "poolAuditorLink");
        _poolReads();
        console.log(string.concat("ok    taxed pool payments V, kind ", vm.toString(k)));
    }

    // ------------------------------------------------------------------ a payment

    /// A number as the `taxes` fixture writes it: a decimal string.
    function _fn(string memory k, uint256 v) private pure returns (string memory) {
        return _f(k, _qs(vm.toString(v)));
    }

    function _payRow(PoolTaxIn memory i) private view returns (string memory r) {
        (, bytes32 uid) = _separator(pt);
        r = string.concat("{", _f("name", _qs("onchain_tax")), _fn("seed", 160), _fn("circuitId", dear ? 15 : 8));
        r = string.concat(r, _f("token", _qs(vm.toString(pt))), _f("chainUid", _qs(vm.toString(uid))));
        r = string.concat(r, _fn("chainId", block.chainid));
        r = string.concat(r, _f("poolId", _qs(vm.toString(bytes32(IZetherPool(pt).poolId())))));
        r = string.concat(r, _fn("index", i.index), _fn("v", PV), _fn("rho", RHO_T + i.index));
        r = string.concat(r, _f("label", _qs(vm.toString(labels[i.index]))), _f("leaves", _leaves(pt)));
        if (dear) r = string.concat(r, _f("aspLabels", _labelsJson()), _fn("aspIndex", i.index));
        r = string.concat(r, _parties(i), _payTerms(i), "}");
    }

    function _labelsJson() private view returns (string memory r) {
        for (uint256 j; j < labels.length; ++j) {
            r = string.concat(r, j == 0 ? "[" : ", ", _qs(vm.toString(labels[j])));
        }
        r = string.concat(r, "]");
    }

    function _parties(PoolTaxIn memory i) private view returns (string memory r) {
        (uint32 epoch,,,,) = IZetherToken(pt).auditorState();
        string memory who = string.concat("[", _qs(vm.toString(uas[1])), ", ", _qs(vm.toString(uas[TAX_USER])));
        string memory key = string.concat("[", _qs(vm.toString(ys[1])), ", ", _qs(vm.toString(ys[TAX_USER])));
        if (i.hiddenFee != 0) {
            who = string.concat(who, ", ", _qs(vm.toString(uas[FEE_USER])));
            key = string.concat(key, ", ", _qs(vm.toString(ys[FEE_USER])));
        }
        r = string.concat(_f("parties", string.concat(who, "]")), _f("keys", string.concat(key, "]")));
        r = string.concat(r, _f("yA", _qs(vm.toString(ys[AUD_USER]))), _fn("keyEpoch", epoch));
        r = string.concat(r, _f("copies", i.copies ? "true" : "false"));
        bytes32 relayer = i.relayed ? MetaTxLib.pad(vm.addr(PAYER_PK)) : bytes32(0);
        r = string.concat(r, _f("relayer", _qs(vm.toString(relayer))), _fn("fee", i.relayed ? RFEE : 0));
        r = string.concat(r, _fn("validUntilBlock", block.number + 100_000));
        r = string.concat(r, _f("deliveryHash", _qs(vm.toString(bytes32(0)))));
        r = string.concat(r, _fn("kemVersionPayee", i.envelopes ? KEM_PAYEE : 0));
        r = string.concat(r, _fn("kemVersionTax", i.envelopes ? KEM_TAX : 0));
    }

    function _payTerms(PoolTaxIn memory i) private view returns (string memory r) {
        IConfidentialTax.TaxTerms memory w = IConfidentialTax(pt).confTaxClass(i.cls).terms;
        (uint64 m,,,) = IConfidentialTax(pt).confMinAmt();
        (uint32 rate, uint64 floor,,,,) = IConfidentialTax(pt).confFeeFloors();
        if (i.hiddenFee == 0) (rate, floor) = (0, 0);
        r = string.concat(_fn("taxClass", i.cls), _fn("taxRateLo", w.taxRateLo), _fn("taxFloor", w.taxFloor));
        r = string.concat(r, _fn("taxRateHi", w.taxRateHi), _fn("taxCap", w.taxCap), _fn("minAmt", m));
        r = string.concat(r, _fn("feeRateLo", rate), _fn("feeFloor", floor), _fn("net", i.net), _fn("tax", i.tax));
        r = string.concat(r, _kv("relayFee", _qs(vm.toString(i.hiddenFee))));
    }

    function _provePay(PoolTaxIn memory i) private returns (PoolTaxCall memory c) {
        _write("tax-fixture.json", _fixture("script/onchain/ZetherTax.s.sol", _payRow(i)));
        _release("taxes");
        string memory j = _read("tax-entries.json");
        (c.p, c.credit, c.sigma, c.link) = abi.decode(
            j.readBytes(".rows[0].args"),
            (
                ZetherPoolTypes.ZetherPoolPayWithTax,
                ZetherPoolTypes.ZetherPoolTaxCredit,
                ZetherPoolTypes.ZetherPoolTaxSigma,
                ZetherPoolTypes.ZetherPoolAuditorLink
            )
        );
        c.ranges = j.readBytes(".rows[0].rangeProofs");
        c.envelopePayee = j.readBytes(".rows[0].envelopePayee");
        c.envelopeTax = j.readBytes(".rows[0].envelopeTax");
        c.splitMemo = j.readBytes(".rows[0].splitMemo");
        c.proof = j.readBytes(".rows[0].proof");
    }

    function _payData(PoolTaxCall memory c) private pure returns (bytes memory) {
        ZetherPoolTypes.ZetherPoolDelivery memory none;
        return abi.encodeCall(
            IZetherPoolTax.mtxPoolPayWithTax,
            (c.p, c.credit, c.sigma, c.ranges, c.envelopePayee, c.envelopeTax, c.splitMemo, none, c.link, c.proof)
        );
    }

    function _pay(PoolTaxIn memory i, string memory what) private returns (PoolTaxCall memory c) {
        c = _provePay(i);
        address relayer = vm.addr(PAYER_PK);
        uint256 r0 = IERC20(pt).balanceOf(relayer);
        vm.stopBroadcast();
        vm.broadcast(PAYER_PK); // always the relayer's key: a spend names no sender, and one for no fee names no relayer
        (bool ok,) = pt.call(_payData(c));
        vm.startBroadcast(pk_);
        require(ok, string.concat("taxed pool payment: ", what));
        require(IERC20(pt).balanceOf(relayer) == r0 + (i.relayed ? RFEE : 0), "the relayer's fee");
        ZetherPoolTypes.ZetherPoolNullifierRecord memory n = IZetherPool(pt).poolNullifier(c.p.nullifier);
        require(n.kind == ZetherPoolTypes.SPEND_PAY_WITH_TAX && n.amount == 0 && n.withdrawMemo == c.p.wMemo, "kind 4");
        require(n.fee == (i.relayed ? RFEE : 0) && n.changeIndex == IZetherPool(pt).poolNextIndex() - 1, "the change");
        (pend[1], pend[TAX_USER]) = (pend[1] + i.net, pend[TAX_USER] + i.tax);
        pend[FEE_USER] += i.hiddenFee;
        _expect(pt, 1, 0, pend[1], string.concat("taxed pool payment (", what, "): the seller"));
        _expect(pt, TAX_USER, 0, pend[TAX_USER], "  the tax account");
        if (i.hiddenFee != 0) _expect(pt, FEE_USER, 0, pend[FEE_USER], "  the hidden fee's payee");
        _recordOf(i, c);
        _onChain(pt, abi.encodeCall(IZetherPool.poolNullifier, (c.p.nullifier)), string.concat("poolNullifier: ", what));
        _onChain(pt, abi.encodeCall(IZetherPoolTax.poolTaxed, (c.p.nullifier)), string.concat("poolTaxed: ", what));
    }

    /// The pool's state when token `pt`'s payments are over.
    function _poolReads() private {
        _readsOf(pt);
        _onChain(pt, abi.encodeCall(IZetherPoolTax.poolTaxedSpends, (0, 100)), "poolTaxedSpends");
        _onChain(pt, abi.encodeCall(IZetherPool.poolNextIndex, ()), "poolNextIndex");
    }

    /// `poolTaxed` of `c`: the tax record's fields, the envelopes, the auditor's copies decrypted (`Y ‖ c ‖ dW ‖ cA ‖ dA` a leg).
    function _recordOf(PoolTaxIn memory i, PoolTaxCall memory c) private {
        ZetherPoolTypes.ZetherPoolTaxedSpend memory s = IZetherPoolTax(pt).poolTaxed(c.p.nullifier);
        require(
            s.tax.taxClass == i.cls && s.tax.feeLeg == (i.hiddenFee != 0) && s.tax.auditorOn == i.copies, "poolTaxed"
        );
        require(s.tax.payee == uas[1] && s.tax.taxAccount == uas[TAX_USER] && s.tax.payId == c.p.payId, "its parties");
        require(keccak256(abi.encodePacked(s.tax.splitMemo)) == keccak256(c.splitMemo), "its split memo");
        bytes memory e;
        if (i.envelopes) {
            e = bytes.concat(c.envelopePayee, bytes8(KEM_PAYEE), c.envelopeTax, bytes8(KEM_TAX));
            require(e.length == 2 * 1688, "two envelopes");
        }
        require(keccak256(s.envelopes) == keccak256(e), "its envelopes");
        require(keccak256(s.auditorKey) == keccak256(ys[AUD_USER]), "its auditor key");
        require(s.creditRecord.length == 640 * (i.hiddenFee != 0 ? 3 : 2), "the credit record's length");
        uint64[2] memory want = [i.net, i.tax];
        for (uint256 j; j < 2; ++j) {
            bytes memory a = _cut(s.creditRecord, 640 * j + 384, 128);
            if (i.copies) {
                require(_decrypt(AUD_USER, a, _cut(s.creditRecord, 640 * j + 512, 128)) == want[j], "the copy");
            } else {
                require(keccak256(a) == keccak256(new bytes(128)), "a copy without an auditor");
            }
        }
    }

    /// `poolTaxedSpends` over the token's `n` spends: the first is `nf`'s, as `poolTaxed` answers it.
    function _pages(bytes32 nf, uint256 n) private view {
        (ZetherPoolTypes.ZetherPoolTaxedSpend[] memory s, uint64 count) = IZetherPoolTax(pt).poolTaxedSpends(0, 100);
        require(count == n && s.length == n, "poolTaxedSpends");
        require(
            keccak256(abi.encode(s[0])) == keccak256(abi.encode(IZetherPoolTax(pt).poolTaxed(nf))),
            "poolTaxedSpends: its first"
        );
    }

    // ------------------------------------------------------------------ the negatives

    function _refuse(bytes memory data, bytes memory err, string memory what) private {
        _neg(pt, data, err, string.concat("negative taxed pool payment: ", what));
    }

    function _same(PoolTaxCall memory c) private pure returns (PoolTaxCall memory) {
        return abi.decode(abi.encode(c), (PoolTaxCall));
    }

    function _termNegatives(PoolTaxCall memory c) private {
        PoolTaxCall memory y = _same(c);
        --y.p.taxRateLo;
        _refuse(_payData(y), abi.encodeWithSelector(IConfidentialTax.TaxTermsMismatch.selector), "a lower tax rate");
        y = _same(c);
        --y.p.feeFloor;
        _refuse(_payData(y), abi.encodeWithSelector(IConfidentialTax.FeeFloorMismatch.selector), "a lower fee floor");
        y = _same(c);
        y.p.taxAccount = uas[OWN_TAX_USER];
        _refuse(
            _payData(y),
            abi.encodeWithSelector(IConfidentialTax.TaxAccountMismatch.selector, uas[TAX_USER], uas[OWN_TAX_USER]),
            "another tax account"
        );
        y = _same(c);
        (y.p.taxClass, y.p.taxRateLo, y.p.taxFloor, y.p.taxRateHi, y.p.taxCap) = (3, 0, 5, 0, 0);
        _refuse(
            _payData(y),
            abi.encodeWithSelector(IConfidentialTax.ConfTaxClassRetired.selector, uint8(3)),
            "a retired class"
        );
    }

    function _proofNegatives(PoolTaxCall memory c) private {
        PoolTaxCall memory y = _same(c);
        y.credit.tax.c = _add(c.credit.tax.c, c.credit.net.c);
        _refuse(_payData(y), abi.encodeWithSelector(IZetherPoolVerifier.BadProof.selector), "a wrong tax amount");
        y = _same(c);
        y.sigma.tax.zV = addmod(c.sigma.tax.zV, 1, ZetherPoolTypes.R);
        _refuse(_payData(y), abi.encodeWithSelector(IZetherPoolTax.BadTaxSigma.selector), "a wrong tax opening");
        y = _same(c);
        y.credit.tax.dA = c.credit.net.dA;
        y.credit.tax.cA = c.credit.net.cA;
        _refuse(_payData(y), abi.encodeWithSelector(IZetherPoolVerifier.BadProof.selector), "another leg's copy");
        y = _same(c);
        y.p.payId = 0;
        _refuse(
            _payData(y),
            abi.encodeWithSelector(IZetherTaxToken.PayEnvelopeWithoutPayId.selector),
            "envelopes without a payId"
        );
    }
}
