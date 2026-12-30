// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {NormalZetherToken} from "../../../src/zether/NormalZetherToken.sol";
import {ZetherRegFixture} from "../../as/confidential/ZetherRegFixture.sol";
import {Holder} from "../../as/helpers/RegFixture.sol";
import {stdJson} from "forge-std/StdJson.sol";
import {typedDigest, g1Json, hexJson, F_PAY, T_G1, T_LEG} from "../ZetherTyped.t.sol";
import {n as num, h} from "../../metatx/NamedEntry.t.sol";
import {ZetherProver} from "./ZetherProver.sol";
import {ZetherTaxProver} from "./ZetherTaxProver.sol";
import {ZetherKeys} from "./ZetherKeys.sol";
import {Catalogue} from "../../helpers/Catalogue.sol";
import {EnvKit} from "../../helpers/EnvKit.sol";
import {nid} from "../../helpers/Ids.sol";
import {MetaTxLib} from "../../../src/common/MetaTxLib.sol";
import {IFactoryToken} from "../../../src/factory/IFactoryToken.sol";
import {IGovernance} from "../../../src/governance/IGovernance.sol";
import {IConfidentialTax} from "../../../src/regulated/IRegulatedToken.sol";
import {IUARegistry} from "../../../src/ua/IUARegistry.sol";
import {ZetherTypes} from "../../../src/zether/ZetherTypes.sol";
import {IZetherToken} from "../../../src/zether/IZetherToken.sol";
import {IZetherTaxToken} from "../../../src/zether/IZetherTaxToken.sol";
import {IZetherSecondAuditorTax} from "../../../src/zether/IZetherSecondAuditor.sol";
import {IZetherTaxVerifier} from "../../../src/zether/ZetherTaxVerifier.sol";
import {ZetherVerifierBase} from "../../../src/zether/ZetherVerifier.sol";

string constant T_TAX_PAY = '"ZetherTaxPay":[{"name":"accSeq","type":"uint64"},{"name":"sendCounter","type":"uint64"},{"name":"validUntilBlock","type":"uint256"},'
    '{"name":"salt","type":"bytes16"},{"name":"beneficiaryUA","type":"bytes32"},{"name":"yFrom","type":"G1"},{"name":"dOut","type":"G1"},{"name":"cDeb","type":"G1"},'
    '{"name":"sealedMemo","type":"bytes"},{"name":"net","type":"ZetherLeg"},{"name":"tax","type":"ZetherLeg"},{"name":"relayFee","type":"ZetherLeg"},'
    '{"name":"taxClass","type":"uint8"},{"name":"taxRateLo","type":"uint32"},{"name":"taxFloor","type":"uint64"},{"name":"taxRateHi","type":"uint32"},'
    '{"name":"taxCap","type":"uint64"},{"name":"minAmt","type":"uint64"},{"name":"feeRateLo","type":"uint32"},{"name":"feeFloor","type":"uint64"},'
    '{"name":"payId","type":"bytes32"},{"name":"envelopePayee","type":"bytes"},{"name":"kemVersionPayee","type":"uint64"},'
    '{"name":"envelopeTax","type":"bytes"},{"name":"kemVersionTax","type":"uint64"}]';

function legJson(IZetherToken.ZetherLeg memory l) pure returns (string memory) {
    return string.concat(
        string.concat('{"yTo":', g1Json(l.yTo), ',"cOut":', g1Json(l.cOut)),
        string.concat(',"cAud":', g1Json(l.cAud), ',"dAud":', g1Json(l.dAud), "}")
    );
}

function taxPayJson(IZetherTaxToken.ZetherTaxPay memory t) pure returns (string memory s) {
    s = string.concat(
        string.concat('{"accSeq":', num(t.accSeq), ',"sendCounter":', num(t.sendCounter)),
        string.concat(',"validUntilBlock":', num(t.validUntilBlock), ',"salt":', hexJson(abi.encodePacked(t.salt))),
        string.concat(',"beneficiaryUA":', h(t.beneficiaryUA), ',"yFrom":', g1Json(t.yFrom))
    );
    s = string.concat(
        s,
        string.concat(',"dOut":', g1Json(t.dOut), ',"cDeb":', g1Json(t.cDeb), ',"sealedMemo":', hexJson(t.sealedMemo)),
        string.concat(',"net":', legJson(t.net), ',"tax":', legJson(t.tax), ',"relayFee":', legJson(t.relayFee))
    );
    s = string.concat(
        s,
        string.concat(
            ',"taxClass":', num(t.taxClass), ',"taxRateLo":', num(t.taxRateLo), ',"taxFloor":', num(t.taxFloor)
        ),
        string.concat(',"taxRateHi":', num(t.taxRateHi), ',"taxCap":', num(t.taxCap), ',"minAmt":', num(t.minAmt)),
        string.concat(',"feeRateLo":', num(t.feeRateLo), ',"feeFloor":', num(t.feeFloor), ',"payId":', h(t.payId))
    );
    s = string.concat(
        s,
        string.concat(',"envelopePayee":', hexJson(t.envelopePayee), ',"kemVersionPayee":', num(t.kemVersionPayee)),
        string.concat(',"envelopeTax":', hexJson(t.envelopeTax), ',"kemVersionTax":', num(t.kemVersionTax), "}")
    );
}

/// The signed overload alone, so `abi.encodeCall` can name it.
interface IZetherTaxSigned {
    function mtxConfidentialPayWithTax(
        MetaTxLib.UAEnvelope calldata e,
        IZetherTaxToken.ZetherTaxPay calldata t,
        bytes32 auditorUA,
        uint8 auditorCheck,
        bytes calldata proof,
        IUARegistry.UASig calldata auth
    ) external returns (bytes32);
}

/// The signed overload alone, so `abi.encodeCall` can name it.
interface ITaxSecondSigned {
    function mtxConfidentialPayWithTaxSecondAuditor(
        MetaTxLib.UAEnvelope calldata e,
        IZetherTaxToken.ZetherTaxPay calldata t,
        IZetherSecondAuditorTax.ZetherTaxSecondAuditorArgs calldata a,
        bytes calldata proof,
        IUARegistry.UASig calldata auth
    ) external returns (bytes32);
}

/// The taxed payment from the confidential balance (spec 2026-12-22-zether-taxed-payment.md §5) on a real token of kind 10 or
/// 11 with the real verifiers: features 23, 33 and 34 beside the regulated ones, class 1 of T1 10 %, `alice` the buyer with
/// `BAL` in `acc`, `bob` the seller, `taxU` the default tax account, `dave` a hidden fee's payee. UNAUDITED.
abstract contract ZetherTaxFixture is ZetherRegFixture {
    uint8 internal constant TAX = 23;
    uint8 internal constant FEE_MIN = 33;
    uint8 internal constant ACCOUNT = 34;
    uint256 internal constant BAL = 2000;
    bytes4 internal constant PAY = IZetherTaxToken.mtxConfidentialPayWithTax.selector;

    User internal taxU;
    bytes32 internal tId;
    ZetherTaxProver internal tprover;
    IZetherTaxVerifier internal taxVer;
    /// The `s` of the next payment when not 0.
    uint256 internal sFix;
    address internal feeHolder = address(0xFEE1);
    address internal mapHolder;
    address internal audHolder = address(0xA0D);

    /// What a test pays: the amounts, the parties (the seller, the tax account, the fee's payee), the references.
    struct Pay {
        uint256 n;
        uint256 tax;
        uint256 fee;
        bool feeLeg;
        uint8 class;
        User[3] to;
        bytes32 ben;
        bytes32 payId;
        bytes[2] env;
        uint64[2] version;
    }

    function setUp() public virtual override {
        super.setUp();
        taxU = _user(0x7A8, address(0xE5));
        tId = ZetherTypes.UA.unwrap(taxU.ua);
        tprover = new ZetherTaxProver();
        taxVer = IZetherTaxVerifier(Catalogue.taxVerifier(address(ZetherVerifierBase(address(ver)).innerProduct())));
        mapHolder = address(new Holder());
        _use(_taxCfg(), "zether-tax");
    }

    function _taxCfg() internal view returns (IFactoryToken.TokenConfig memory c) {
        c = _regCfg(true, uint256(1) << 40);
        c.grantDelay = 0;
        c.features |= (uint256(1) << TAX) | (uint256(1) << FEE_MIN) | (uint256(1) << ACCOUNT) | (uint256(1) << 32);
        c.reg.taxRecipient = bytes32(uint256(0x7A0));
    }

    /// A token of `c` becomes `tok`: the holders of bits 32, 33 and 34, the default account, class 1, `alice` funded.
    function _use(IFactoryToken.TokenConfig memory c, bytes32 salt_) internal {
        tok = NormalZetherToken(factory.createToken(_kind(), 1, abi.encode(c), salt_));
        bytes32 w = _word();
        vm.startPrank(ownerA);
        if (c.features >> 32 & 1 == 1) IGovernance(address(tok)).grantRole(32, nid(audHolder), w);
        IGovernance(address(tok)).grantRole(FEE_MIN, nid(feeHolder), w);
        IGovernance(address(tok)).grantRole(ACCOUNT, nid(mapHolder), w);
        vm.stopPrank();
        vm.prank(issuer);
        _c().setConfTaxAccount(tId, w);
        _class(1, 1, 100_000, 0, false, 0);
        _funded(BAL);
    }

    function _word() internal view returns (bytes32) {
        return EnvKit.codeUidOf(address(tok));
    }

    function _c() internal view returns (IConfidentialTax) {
        return IConfidentialTax(address(tok));
    }

    function _x() internal view returns (IZetherTaxToken) {
        return IZetherTaxToken(address(tok));
    }

    function _class(uint8 id, uint8 mode, uint32 lo, uint32 hi, bool capped, uint64 floor) internal {
        bytes32 w = _word();
        vm.prank(issuer);
        _c().setConfTaxClass(id, mode, lo, hi, capped, floor, w);
    }

    function _retire(uint8 id) internal {
        bytes32 w = _word();
        vm.prank(issuer);
        _c().retireConfTaxClass(id, w);
    }

    function _minAmt(uint64 v) internal {
        bytes32 w = _word();
        vm.prank(issuer);
        _c().setConfMinAmt(v, w);
    }

    function _floors(uint32 rate, uint64 floor) internal {
        bytes32 w = _word();
        vm.prank(feeHolder);
        _c().setConfFeeFloors(rate, floor, w);
    }

    function _map(bytes32 seller, bytes32 account) internal {
        bytes32 w = _word();
        vm.prank(mapHolder);
        _c().setTaxAccountOf(seller, account, w);
    }

    /// The auditor key becomes `[x]G` in epoch `epoch` (notice 0: at once).
    function _auditorIs(uint256 x, uint32 epoch) internal {
        (bytes memory key, bytes memory pop, bytes32 w) = (ZetherKeys.pub(x, bls), _auditorPop(tok, x, epoch), _word());
        vm.prank(audHolder);
        tok.setAuditorKey(key, epoch, pop, w);
        audUA = _uaOfKey(x);
    }

    /// The registry answers a `zether-pool` KEM record for every UA and version (what an envelope's key must have).
    function _kemRecords() internal {
        IUARegistry.KemKey memory k;
        vm.mockCall(
            address(reg),
            abi.encodeWithSelector(IUARegistry.paymentKemAt.selector),
            abi.encode(k, bytes32(uint256(1)), "")
        );
    }

    // ------------------------------------------------------------------ a payment

    /// `n` to `bob` with `tax` to the tax account under class 1, no fee, no reference.
    function _pay(uint256 n, uint256 tax) internal view returns (Pay memory p) {
        (p.n, p.tax, p.class) = (n, tax, 1);
        p.to = [bob, taxU, dave];
    }

    function _payFee(uint256 n, uint256 tax, uint256 fee) internal view returns (Pay memory p) {
        p = _pay(n, tax);
        (p.fee, p.feeLeg) = (fee, true);
    }

    function _env1680(uint8 tag) internal pure returns (bytes memory b) {
        b = new bytes(1680);
        for (uint256 i; i < 1680; ++i) {
            b[i] = bytes1(uint8(i) ^ tag);
        }
    }

    function _legs(Pay memory p) internal pure returns (uint256) {
        return p.feeLeg ? 3 : 2;
    }

    function _vals(Pay memory p) internal pure returns (uint256[] memory v) {
        v = new uint256[](_legs(p));
        (v[0], v[1]) = (p.n, p.tax);
        if (p.feeLeg) v[2] = p.fee;
    }

    function _sOf(Pay memory p) internal view returns (uint256) {
        if (sFix != 0) return sFix;
        return uint256(keccak256(abi.encode(alice.x, tok.sendCounter(alice.ua), p.n, p.tax, p.fee, address(tok))))
            % ver.groupOrder();
    }

    /// The call's parameters: `alice`'s account, the class's words and the floors in force.
    function _args(Pay memory p) internal view returns (IZetherTaxToken.ZetherTaxPay memory t) {
        IZetherToken.AccountState memory st = tok.accountState(alice.ua);
        (t.accSeq, t.sendCounter) = (uint64(st.accSeq), uint64(st.sendCounter));
        (t.validUntilBlock, t.salt, t.beneficiaryUA) = (vub, salt, p.ben);
        _points(t, p);
        t.sealedMemo = new bytes(1 + 40 * _legs(p));
        t.sealedMemo[0] = 0x5E;
        IConfidentialTax.TaxTerms memory w = _c().confTaxClass(p.class).terms;
        (t.taxClass, t.taxRateLo, t.taxFloor, t.taxRateHi, t.taxCap) =
        (p.class, w.taxRateLo, w.taxFloor, w.taxRateHi, w.taxCap);
        (t.minAmt,,,) = _c().confMinAmt();
        if (p.feeLeg) (t.feeRateLo, t.feeFloor,,,,) = _c().confFeeFloors();
        t.payId = p.payId;
        (t.envelopePayee, t.kemVersionPayee) = (p.env[0], p.version[0]);
        (t.envelopeTax, t.kemVersionTax) = (p.env[1], p.version[1]);
    }

    function _points(IZetherTaxToken.ZetherTaxPay memory t, Pay memory p) internal view {
        uint256 s = _sOf(p);
        uint256 r = ver.groupOrder();
        bytes memory aud = _aud(tok);
        uint256 sum = addmod(addmod(p.n, p.tax, r), p.fee, r);
        (, bytes memory dOut, bytes memory cDeb,) = prover.ciphertexts(ver, alice.y, alice.y, aud, sum, s);
        (t.yFrom, t.dOut, t.cDeb) = (_zPoint(alice.y, 0), _zPoint(dOut, 0), _zPoint(cDeb, 0));
        t.net = _leg(p.to[0], aud, p.n, s, 0);
        t.tax = _leg(p.to[1], aud, p.tax, s, 1);
        if (p.feeLeg) t.relayFee = _leg(p.to[2], aud, p.fee, s, 2);
    }

    function _leg(User memory to, bytes memory aud, uint256 v, uint256 s, uint256 j)
        internal
        view
        returns (IZetherToken.ZetherLeg memory l)
    {
        (bytes memory cOut,,,) = prover.ciphertexts(ver, alice.y, to.y, aud, v, s);
        (bytes memory cAud, bytes memory dAud) = prover.audCopy(ver, aud, v, _tAud(s, j));
        l = IZetherToken.ZetherLeg(_zPoint(to.y, 0), _zPoint(cOut, 0), _zPoint(cAud, 0), _zPoint(dAud, 0));
    }

    /// The proof of `t` for `p`'s amounts and `bal` in `alice`'s `acc`, over the token's own statement.
    function _proof(IZetherTaxToken.ZetherTaxPay memory t, Pay memory p, uint256 bal, bytes32 binding)
        internal
        view
        returns (bytes memory)
    {
        return _proofOver(_x().taxStatement(t, _namedAud(t), audCheck, binding), t, p, bal);
    }

    function _proofOver(bytes memory st, IZetherTaxToken.ZetherTaxPay memory t, Pay memory p, uint256 bal)
        internal
        view
        returns (bytes memory)
    {
        return tprover.proveTax(
            ver,
            taxVer.innerProduct(),
            st,
            _witnessOf(p, bal),
            ZetherTaxProver.Rule(t.taxRateLo, t.taxFloor, t.taxRateHi, t.taxCap, t.minAmt, t.feeRateLo, t.feeFloor)
        );
    }

    function _witnessOf(Pay memory p, uint256 bal) internal view returns (ZetherProver.MultiWitness memory w) {
        uint256 r = ver.groupOrder();
        uint256 s = _sOf(p);
        uint256[] memory v = _vals(p);
        if (p.ben != 0) bal -= FEE;
        (w.x, w.s, w.v, w.seed) = (alice.x, s, v, keccak256(abi.encode(s)));
        (w.t, w.gammaV, w.bPrime) = (new uint256[](v.length), new uint256[](v.length), bal);
        for (uint256 j; j < v.length; ++j) {
            (w.t[j], w.gammaV[j]) = (_tAud(s, j), 0x1234 + 7 * j);
            w.bPrime = addmod(w.bPrime, r - v[j], r); // a balance too small gives a value no range proof takes
        }
        w.gammaB = 0x5678;
    }

    /// `p` built, proven for a direct call and landed; `bal` in `alice`'s `acc`.
    function _land(Pay memory p, uint256 bal)
        internal
        returns (bytes32 ref, IZetherTaxToken.ZetherTaxPay memory t, bytes memory proof)
    {
        t = _args(p);
        proof = _proof(t, p, bal, 0);
        ref = _x().mtxConfidentialPayWithTax(t, _namedAud(t), audCheck, proof);
    }

    /// The signed call of `t` under `e`, `payer`'s signature over the wallet's own digest of the named struct.
    function _named(MetaTxLib.UAEnvelope memory e, IZetherTaxToken.ZetherTaxPay memory t, bytes memory proof)
        internal
        view
        returns (bytes memory)
    {
        return abi.encodeCall(
            IZetherTaxSigned.mtxConfidentialPayWithTax,
            (e, t, _namedAud(t), audCheck, proof, _auth(e, _digest(e, t, proof), false))
        );
    }

    /// `_msg` writes no fee recipient; a restricted one is the signer's word.
    function _bound(string memory m, MetaTxLib.UAEnvelope memory e) private pure returns (string memory) {
        if (e.mode & MetaTxLib.MODE_RESTRICT_FEE_RECIPIENT == 0) return m;
        string memory k = '"feeRecipient":"';
        return vm.replace(m, string.concat(k, vm.toString(address(0))), string.concat(k, vm.toString(e.feeRecipient)));
    }

    function _digest(MetaTxLib.UAEnvelope memory e, IZetherTaxToken.ZetherTaxPay memory t, bytes memory proof)
        internal
        view
        returns (bytes32)
    {
        return typedDigest(
            address(tok),
            "UAZetherPayWithTax",
            _fields(true, "ZetherTaxPay", F_PAY),
            string.concat(",", T_G1, ",", T_LEG, ",", T_TAX_PAY),
            _bound(_msg(e.from, _payMsg(taxPayJson(t), _namedAud(t), audCheck, proof), e), e)
        );
    }

    // ------------------------------------------------------------------ refusals

    /// The parties' accounts, the supply and the sender's records.
    function _state() internal view returns (bytes32) {
        bytes memory b = abi.encode(tok.totalShielded(), tok.balanceOf(SHIELD_POOL_));
        User[5] memory us = [alice, bob, carol, dave, taxU];
        for (uint256 i; i < 5; ++i) {
            b = bytes.concat(b, abi.encode(tok.accountState(us[i].ua)));
        }
        bytes32 ref = _ref(tok, alice, tok.sendCounter(alice.ua));
        return keccak256(bytes.concat(b, tok.transferEntry(ref), abi.encode(_x().taxedEntry(ref))));
    }

    /// The direct call of `t` is refused with `err`, nothing moved.
    function _refused(IZetherTaxToken.ZetherTaxPay memory t, bytes memory proof, bytes memory err) internal {
        bytes32 s = _state();
        vm.expectRevert(err);
        _x().mtxConfidentialPayWithTax(t, _namedAud(t), audCheck, proof);
        assertEq(_state(), s, "nothing moved");
    }

    /// Refused before the proof: with no proof at all the named check answers, and `_reaches` is its control.
    function _early(IZetherTaxToken.ZetherTaxPay memory t, bytes memory err) internal {
        _refused(t, "", err);
    }

    /// `t` passes every check before the proof.
    function _reaches(IZetherTaxToken.ZetherTaxPay memory t) internal {
        _refused(t, "", abi.encodeWithSelector(IZetherToken.ProofRejected.selector));
    }

    // ------------------------------------------------------------------ the parties' balances

    /// `alice` holds `a` in `acc`; the seller, the tax account and the fee's payee hold `n`, `t`, `f` in `pending`.
    function _hold(uint256 a, uint256 n, uint256 t, uint256 f) internal view {
        assertTrue(_holds(tok, alice, a, true), "the buyer");
        assertTrue(_holds(tok, bob, n, false), "the seller");
        assertTrue(_holds(tok, taxU, t, false), "the tax account");
        assertTrue(_holds(tok, dave, f, false), "the fee's payee");
    }
}

/// The Rust prover and the production reader through `zether-cli` (ffi), as `ZetherProverCross.t.sol` builds and runs it;
/// skipped without `ZETHER_CLI`.
abstract contract ZetherTaxCli is ZetherTaxFixture {
    using stdJson for string;

    /// The KEM key and seed, and the reference, of row `i` of `vectors/tax/envelope.json` (0 the payee's, 1 the tax account's).
    function _kem(uint256 i, string memory k) internal view returns (bytes memory) {
        string memory j = vm.readFile("../vectors/tax/envelope.json");
        return j.readBytes(string.concat(".rows[", vm.toString(i), "].", k));
    }

    function _cli(string memory cmd, string memory req) internal returns (string memory out) {
        string[] memory a = new string[](6);
        (a[0], a[1], a[2]) = ("bash", "-c", "printf '%s' \"$2\" | \"$0\" \"$1\"");
        (a[3], a[4], a[5]) = (vm.envString("ZETHER_CLI"), cmd, req);
        out = string(vm.ffi(a));
        require(bytes(out).length != 0, string.concat(cmd, " failed"));
    }

    function _q(string memory k, string memory v) internal pure returns (string memory) {
        return string.concat('"', k, '":"', v, '"');
    }

    function _u(string memory k, uint256 v) internal pure returns (string memory) {
        return _q(k, vm.toString(v));
    }

    function _b(string memory k, bytes memory v) internal pure returns (string memory) {
        return _q(k, vm.toString(v));
    }

    function _w(string memory k, bytes32 v) internal pure returns (string memory) {
        return _q(k, vm.toString(v));
    }

    function _f(string memory k, bool v) internal pure returns (string memory) {
        return string.concat('"', k, '":', v ? "true" : "false");
    }

    /// `{` curve, the key `x`, the chain and the token: what a receiver starts from.
    function _start(uint256 x) internal view returns (string memory) {
        return string.concat(
            string.concat('{"curve":"bls12381","key":{', _w("x", bytes32(x)), "},", _u("chainId", block.chainid)),
            string.concat(",", _w("chainUid", tok.chainUid()), ",", _q("token", vm.toString(address(tok))))
        );
    }

    function _party(string memory k, User memory u, uint256 v) internal pure returns (string memory) {
        return string.concat(
            ',"', k, '":{', _w("ua", ZetherTypes.UA.unwrap(u.ua)), ",", _b("yTo", u.y), ",", _u("amount", v), "}"
        );
    }

    /// The production builder's request for `p` with `bal` in `acc`; `p.env[role]` names a present envelope by any content.
    function _request(Pay memory p, uint256 bal, bytes32 binding) internal view returns (string memory r) {
        IZetherToken.AccountState memory st = tok.accountState(alice.ua);
        IZetherTaxToken.ZetherTaxPay memory t = _args(p); // the words in force
        r = string.concat(
            _start(alice.x),
            string.concat(",", _u("sendCounter", st.sendCounter), ",", _u("accSeq", st.accSeq)),
            string.concat(",", _u("validUntilBlock", vub), ',"acc":{', _b("C", st.accC), ",", _b("D", st.accD), "}"),
            string.concat(",", _u("balance", bal), ',"taxClass":', vm.toString(p.class))
        );
        r = string.concat(
            r,
            string.concat(',"terms":{', _u("taxRateLo", t.taxRateLo), ",", _u("taxFloor", t.taxFloor)),
            string.concat(",", _u("taxRateHi", t.taxRateHi), ",", _u("taxCap", t.taxCap), ",", _u("minAmt", t.minAmt)),
            string.concat(",", _u("feeRateLo", t.feeRateLo), ",", _u("feeFloor", t.feeFloor), "}")
        );
        r = string.concat(r, _party("net", p.to[0], p.n), _party("tax", p.to[1], p.tax));
        if (p.feeLeg) r = string.concat(r, _party("relayFee", p.to[2], p.fee));
        if (p.ben != 0) r = string.concat(r, ",", _w("beneficiary", p.ben), ",", _u("fee", FEE));
        if (binding != 0) r = string.concat(r, ",", _w("envelopeBinding", binding));
        r = string.concat(r, ",", _b("tokenAuditor", tok.auditorKey()), ",", _f("auditor", !audOut));
        if (!audOut) r = string.concat(r, ",", _w("auditorUA", audUA), ',"auditorCheck":', vm.toString(audCheck));
        return string.concat(r, ",", _w("payId", p.payId), _envelopes(p), "}");
    }

    function _envelopes(Pay memory p) internal view returns (string memory r) {
        if (p.payId == 0) return "";
        r = string.concat(
            ',"reference":{', _b("salt", _kem(0, "salt")), ",", _b("payNo", _kem(0, "payNo")), '},"envelopes":['
        );
        bool any;
        for (uint256 i; i < 2; ++i) {
            if (p.env[i].length == 0) continue;
            r = string.concat(
                r,
                any ? "," : "",
                '{"role":',
                vm.toString(i),
                ",",
                _u("kemVersion", p.version[i]),
                ",",
                _b("kemPk", _kem(i, "kemPk")),
                "}"
            );
            any = true;
        }
        return string.concat(r, "]");
    }

    /// The builder's answer as the call's parameters.
    function _built(Pay memory p, string memory out) internal view returns (IZetherTaxToken.ZetherTaxPay memory t) {
        t = _args(p);
        t.salt = bytes16(out.readBytes(".salt"));
        bytes memory memo = out.readBytes(".memo");
        for (uint256 i; i < t.sealedMemo.length; ++i) {
            t.sealedMemo[i] = memo[16 + i];
        }
        (t.dOut, t.cDeb) = (_zPoint(out.readBytes(".dOut"), 0), _zPoint(out.readBytes(".cDeb"), 0));
        t.net = _outLeg(out, 0);
        t.tax = _outLeg(out, 1);
        if (p.feeLeg) t.relayFee = _outLeg(out, 2);
        uint256 k;
        if (p.env[0].length != 0) t.envelopePayee = out.readBytes(_envAt(k++));
        if (p.env[1].length != 0) t.envelopeTax = out.readBytes(_envAt(k));
    }

    function _envAt(uint256 i) private pure returns (string memory) {
        return string.concat(".envelopes[", vm.toString(i), "].envelope");
    }

    function _outLeg(string memory out, uint256 j) private pure returns (IZetherToken.ZetherLeg memory l) {
        string memory at = string.concat(".legs[", vm.toString(j), "].");
        l.yTo = _zPoint(out.readBytes(string.concat(at, "yTo")), 0);
        l.cOut = _zPoint(out.readBytes(string.concat(at, "cOut")), 0);
        l.cAud = _zPoint(out.readBytes(string.concat(at, "cAud")), 0);
        l.dAud = _zPoint(out.readBytes(string.concat(at, "dAud")), 0);
    }
}
