// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {IFactoryToken} from "../../src/factory/IFactoryToken.sol";
import {ITransferDisclosure} from "../../src/zether/ITransferDisclosure.sol";
import {IZetherSecondAuditor, IZetherSecondAuditorTax} from "../../src/zether/IZetherSecondAuditor.sol";
import {IZetherTaxToken} from "../../src/zether/IZetherTaxToken.sol";
import {IZetherToken} from "../../src/zether/IZetherToken.sol";
import {NormalZetherToken} from "../../src/zether/NormalZetherToken.sol";
import {ZetherLib} from "../../src/zether/ZetherLib.sol";
import {ZetherSecondAuditorLib} from "../../src/zether/ZetherSecondAuditorLib.sol";
import {ZetherTypes} from "../../src/zether/ZetherTypes.sol";
import {IZetherPool} from "../../src/zether/pool/IZetherPool.sol";
import {ZetherPoolLib} from "../../src/zether/pool/ZetherPoolLib.sol";
import {ZetherPoolSecondAuditorLib} from "../../src/zether/pool/ZetherPoolSecondAuditorLib.sol";
import {ZetherPoolSecondAuditorTaxLib} from "../../src/zether/pool/ZetherPoolSecondAuditorTaxLib.sol";
import {ZetherPoolStore} from "../../src/zether/pool/ZetherPoolStore.sol";
import {ZetherPoolTypes} from "../../src/zether/pool/ZetherPoolTypes.sol";
import {ZetherKeys} from "./helpers/ZetherKeys.sol";
import {ZetherSecondAuditorProver} from "./helpers/ZetherSecondAuditorProver.sol";
import {ZetherTaxProver} from "./helpers/ZetherTaxProver.sol";
import {ZetherStateRows} from "./ZetherStateVectors.t.sol";

/// The state effects of a pool payout with C, by the libraries' own writers and no proof: run as the token's implementation, so the
/// words are the token's.
contract PoolPayoutWriter {
    /// `ZetherPoolSecondAuditorLib._effects`' words of the nullifier, the credit, the reference and C.
    function hidden(
        bytes32 nf,
        IZetherToken.G1 calldata y,
        ZetherPoolTypes.ZetherPoolCredit calldata credit,
        IZetherToken.G1 calldata cWa2,
        bytes32 c,
        bytes32 payId,
        bool compact
    ) external {
        ZetherPoolStore.Layout storage l = ZetherPoolStore.$();
        l.nullifiers[nf] = ZetherPoolTypes.SPEND_WITHDRAW_HIDDEN_SECOND_AUDITOR;
        l.spends[l.spendCount++] = nf;
        ZetherLib.ZetherStorage storage z = ZetherLib.$();
        ZetherTypes.DisclosureMode m = z.disclosureMode;
        z.disclosureMode = compact ? ZetherTypes.DisclosureMode.COMPACT : ZetherTypes.DisclosureMode.BUNDLE;
        ZetherPoolSecondAuditorLib._storeCredit(nf, y, credit, cWa2);
        z.disclosureMode = m;
        ZetherSecondAuditorLib._storePayId(nf, payId);
        bool copy = !ZetherPoolLib._isO(credit.cWa);
        ZetherSecondAuditorLib._name(nf, c, copy, true, 1, ZetherSecondAuditorLib.FORM_POOL);
    }

    function taxed(
        ZetherPoolTypes.ZetherPoolPayWithTax calldata p,
        ZetherPoolTypes.ZetherPoolTaxCredit calldata credit,
        IZetherSecondAuditorTax.ZetherPoolPayWithTaxSecondAuditorArgs calldata a,
        ZetherPoolTypes.ZetherPoolTaxSigma calldata sigma,
        ZetherPoolTypes.ZetherPoolDelivery calldata delivery,
        ZetherPoolTypes.ZetherPoolAuditorLink calldata link
    ) external {
        ZetherPoolSecondAuditorTaxLib.payEffects(p, credit, a, sigma, msg.data[:0], delivery, link);
    }
}

/// @notice SAU-0038, SAU-0039, SAU-0050, SAU-0074: the stored layouts of a payment with a second auditor as the contracts write
///         them, with each reader's request from the raw words and its answer. C's key is `m/12381/60/1/8` (the rows' "dave"), the
///         token's auditor's `m/12381/60/0/8`, the payee's `m/12381/60/1/7` ("bob"), so every wallet derives them. The transfers
///         and the taxed payments (forms 1, 3) are calls with real proofs on a token of kind 10; the pool payouts (forms 4, 5)
///         are written by the libraries' effects alone, at the same token (`PoolPayoutWriter`): `zether-pool/aud2-*-entries.json`
///         hold the proven ones. `reads`: C's read of every form, the built readers' (`auditorRead`, `poolCredit`, `poolTaxed`) with the
///         two second-auditor words. `refused`: one change each of a row of `reads` (`twin`), the built readers without the two
///         words among them. `openings`: C's opening (kind 4) of each copy of forms 1 and 3, accepted by `ZetherDisclosure`. `spends`:
///         the word of each payout's nullifier, of kind 5 or 6. `STATE_VECTORS=1` writes
///         `smartcontracts/vectors/zether/state_second_auditor.json` (the commit in `CONTRACT_COMMIT`); without it the test holds
///         the file to this build, but for the commit's two lines. UNAUDITED.
contract ZetherSecondAuditorStateVectorsTest is ZetherStateRows {
    ITransferDisclosure.OpeningKind internal constant K = ITransferDisclosure.OpeningKind.SECOND_AUDITOR;
    bytes32 internal constant PAY_REF = keccak256("invoice");

    struct Row {
        uint8 form;
        bool copy;
        bytes32 payId;
        uint32 epoch;
    }

    /// Beside the base's `ents`, by index.
    Row[] internal more;
    ZetherSecondAuditorProver internal prover2;
    User internal chloe;
    bytes32 internal cUA;
    uint256 internal bal = BAL;
    string internal out;

    function setUp() public override {
        super.setUp();
        prover2 = new ZetherSecondAuditorProver();
        IFactoryToken.TokenConfig memory c = _taxCfg();
        c.conf.auditorKey = ZetherKeys.pub(XAUD, bls);
        audUA = _uaOfKey(XAUD);
        _use(c, "zether-state-second");
        tok3 = tok; // the base's `_tax`: a token with tax records
        bob = _user(XB, address(0xB22));
        chloe = _user(XD, address(0xD44));
        (bId, cUA) = (ZetherTypes.UA.unwrap(bob.ua), ZetherTypes.UA.unwrap(chloe.ua));
    }

    function _s() internal view returns (IZetherSecondAuditorTax) {
        return IZetherSecondAuditorTax(address(tok));
    }

    function _add(string memory name, bytes32 ref, User[] memory to, uint256[] memory vs, Row memory r) internal {
        _pushTo(ents.push(), name, ref, uint64(tok.sendCounter(alice.ua)), to, vs);
        if (r.form < 4) --ents[ents.length - 1].counter;
        more.push(r);
        _checkRecord(name, ref, to.length, r);
    }

    function _checkRecord(string memory name, bytes32 ref, uint256 legs, Row memory r) internal view {
        IZetherSecondAuditor.SecondAuditorRecord memory x = IZetherSecondAuditor(address(tok)).secondAuditorOf(ref);
        assertEq(
            abi.encode(x.secondAuditorUA, x.stateCopy, x.pool, x.legs, x.form, x.landedBlock, x.payId),
            abi.encode(cUA, r.copy, r.form > 3, legs, r.form, block.number, r.payId),
            name
        );
        assertEq(IZetherSecondAuditor(address(tok)).secondAuditorEntryAt(cUA, x.index), ref, "C's list");
    }

    // ------------------------------------------------------------------ the payments

    /// Form 1: `vs` to `to`, record mode `mode`, the token's auditor's copies as `audOut` says.
    function _transfer(string memory name, User[] memory to, uint256[] memory vs, uint8 mode, bytes32 payId) internal {
        uint256 s = 0x5E1 + ents.length;
        bytes32 ref = _sendC(to, vs, s, mode, payId);
        for (uint256 j; j < to.length; ++j) {
            bal -= vs[j];
        }
        _add(name, ref, to, vs, Row(1, !audOut, payId, 0));
    }

    function _sendC(User[] memory to, uint256[] memory vs, uint256 s, uint8 mode, bytes32 payId)
        internal
        returns (bytes32)
    {
        bytes memory p = _multiPayload(tok, alice, to, vs, s, tok.accountState(alice.ua));
        if (mode == 0) p = bytes.concat(p, _memo(to.length));
        IZetherToken.ZetherMulti memory t = _zMulti(p, _none());
        IZetherSecondAuditor.ZetherSecondAuditorArgs memory a;
        a.cAud2 = new IZetherToken.G1[](to.length);
        for (uint256 j; j < to.length; ++j) {
            (a.cAud2[j], t.legs[j].dAud) = _copyC(vs[j], _tAud(s, j));
        }
        (a.auditorUA, a.secondAuditorUA, a.payId, a.recordMode) = (_namedAud(t), cUA, payId, mode);
        bytes memory st = _s2().transferSecondAuditorStatement(t, a, 0);
        p = prover2.proveTransferMulti(ver, st, _multiWitness(alice.x, s, vs, bal));
        return _s2().mtxConfidentialTransferSecondAuditor(t, a, p);
    }

    /// C's copy of `v` and its commitment.
    function _copyC(uint256 v, uint256 t) internal view returns (IZetherToken.G1 memory, IZetherToken.G1 memory) {
        (bytes memory c, bytes memory d) = prover.audCopy(ver, chloe.y, v, t);
        return (_zPoint(c, 0), _zPoint(d, 0));
    }

    function _s2() internal view returns (IZetherSecondAuditor) {
        return IZetherSecondAuditor(address(tok));
    }

    /// Form 3: `p` from `alice`'s balance.
    function _taxPay(string memory name, Pay memory p) internal {
        bytes32 ref = _sendTaxC(p);
        bal -= p.n + p.tax + p.fee;
        _add(name, ref, _payees(p), _vals(p), Row(3, !audOut, p.payId, 0));
    }

    function _sendTaxC(Pay memory p) internal returns (bytes32) {
        IZetherTaxToken.ZetherTaxPay memory t = _args(p);
        IZetherSecondAuditorTax.ZetherTaxSecondAuditorArgs memory a;
        (a.cAud2, t.net.dAud) = _copyC(p.n, _tAud(_sOf(p), 0));
        (a.auditorUA, a.secondAuditorUA) = (_namedAud(t), cUA);
        bytes memory st = _s().taxSecondAuditorStatement(t, a, 0);
        return _s().mtxConfidentialPayWithTaxSecondAuditor(t, a, _proveC(st, p, _rule(t)));
    }

    function _rule(IZetherTaxToken.ZetherTaxPay memory t) internal pure returns (ZetherTaxProver.Rule memory) {
        return ZetherTaxProver.Rule(t.taxRateLo, t.taxFloor, t.taxRateHi, t.taxCap, t.minAmt, t.feeRateLo, t.feeFloor);
    }

    function _proveC(bytes memory st, Pay memory p, ZetherTaxProver.Rule memory r)
        internal
        view
        returns (bytes memory)
    {
        return prover2.proveTax(ver, taxVer.innerProduct(), st, _witnessOf(p, bal), r);
    }

    function _payees(Pay memory p) internal pure returns (User[] memory to) {
        to = new User[](_legs(p));
        for (uint256 j; j < to.length; ++j) {
            to[j] = p.to[j];
        }
    }

    /// The writer's code at the token's implementation for one call, then the implementation's own again.
    function _as(bytes memory data) internal {
        address impl = factory.implementationOf(_kind(), 1);
        bytes memory code = impl.code;
        vm.etch(impl, type(PoolPayoutWriter).runtimeCode);
        (bool ok,) = address(tok).call(data);
        vm.etch(impl, code);
        assertTrue(ok, "the writer");
    }

    /// A hidden payout's credit of `v` to `bob`: its key, the record's points, C's copy.
    function _credit(uint256 v)
        internal
        view
        returns (IZetherToken.G1 memory y, ZetherPoolTypes.ZetherPoolCredit memory c, IZetherToken.G1 memory cWa2)
    {
        IZetherToken.ZetherLeg memory l = _leg(bob, _aud(tok), v, 0x77, 0);
        (y, c.cW, c.cWa) = (l.yTo, l.cOut, l.cAud);
        c.dW = _dOut(v, 0x77);
        (cWa2, c.dWa) = _copyC(v, _tAud(0x77, 0));
    }

    /// Form 4: `v` to `bob`.
    function _hidden(string memory name, uint256 v, bytes32 payId, bool compact) internal {
        bytes32 nf = bytes32(uint256(keccak256(bytes(name))) >> 8);
        {
            (IZetherToken.G1 memory y, ZetherPoolTypes.ZetherPoolCredit memory c, IZetherToken.G1 memory c2) =
                _credit(v);
            _as(abi.encodeCall(PoolPayoutWriter.hidden, (nf, y, c, c2, cUA, payId, compact)));
        }
        (User[] memory to, uint256[] memory vs) = (new User[](1), new uint256[](1));
        (to[0], vs[0]) = (bob, v);
        _add(name, nf, to, vs, Row(4, !audOut, payId, 0));
        assertEq(IZetherPool(address(tok)).poolNullifier(nf).kind, 5, "the nullifier's kind");
    }

    function _dOut(uint256 v, uint256 s) internal view returns (IZetherToken.G1 memory) {
        (, bytes memory d,,) = prover.ciphertexts(ver, alice.y, bob.y, _aud(tok), v, s);
        return _zPoint(d, 0);
    }

    /// Form 5: `q` from a note.
    function _poolTax(string memory name, Pay memory q) internal {
        bytes32 nf = bytes32(uint256(keccak256(bytes(name))) >> 8);
        _as(_taxedCall(nf, q));
        _add(name, nf, _payees(q), _vals(q), Row(5, !audOut, q.payId, 0));
        assertEq(IZetherPool(address(tok)).poolNullifier(nf).kind, 6, "the nullifier's kind");
    }

    function _taxedCall(bytes32 nf, Pay memory q) internal view returns (bytes memory) {
        ZetherPoolTypes.ZetherPoolPayWithTax memory p;
        (p.nullifier, p.payee, p.taxAccount, p.payId, p.taxClass) = (nf, bId, tId, q.payId, q.class);
        if (q.feeLeg) p.feePayee = ZetherTypes.UA.unwrap(q.to[2].ua);
        p.kemVersionPayee = q.version[0];
        ZetherPoolTypes.ZetherPoolTaxCredit memory c;
        c.dW = _dOut(q.n, 0x99);
        (c.net, c.tax) = (_poolLeg(bob, q.n, 0), _poolLeg(taxU, q.tax, 1));
        if (q.feeLeg) c.relayFee = _poolLeg(q.to[2], q.fee, 2);
        IZetherSecondAuditorTax.ZetherPoolPayWithTaxSecondAuditorArgs memory a;
        (a.secondAuditorUA, a.envelopePayee, a.splitMemo) = (cUA, q.env[0], new bytes(24));
        (a.cA2, c.net.dA) = _copyC(q.n, _tAud(0x99, 0));
        return _taxedData(p, c, a);
    }

    function _taxedData(
        ZetherPoolTypes.ZetherPoolPayWithTax memory p,
        ZetherPoolTypes.ZetherPoolTaxCredit memory c,
        IZetherSecondAuditorTax.ZetherPoolPayWithTaxSecondAuditorArgs memory a
    ) internal pure returns (bytes memory) {
        ZetherPoolTypes.ZetherPoolTaxSigma memory z;
        ZetherPoolTypes.ZetherPoolDelivery memory none;
        ZetherPoolTypes.ZetherPoolAuditorLink memory link;
        return abi.encodeCall(PoolPayoutWriter.taxed, (p, c, a, z, none, link));
    }

    function _poolLeg(User memory to, uint256 v, uint256 j)
        internal
        view
        returns (ZetherPoolTypes.ZetherPoolTaxCreditLeg memory)
    {
        IZetherToken.ZetherLeg memory l = _leg(to, _aud(tok), v, 0x99, j);
        IZetherToken.G1 memory o;
        return ZetherPoolTypes.ZetherPoolTaxCreditLeg(l.cOut, l.cAud, l.dAud, o);
    }

    function _payAll() internal {
        _transfer("transfer: bob 10, carol 11, in the bundle form", _two(bob, carol), _vs(10, 11), 0, 0);
        _taxPay("taxed: bob 1000, tax 100", _pay(1000, 100));
        _hidden("pool payout: bob 600, inline", 600, 0, false);
        _poolTax("pool taxed: bob 700, tax 70", _pay(700, 70));
        audOut = true;
        _transfer(
            "transfer: bob 12, carol 13, by pointer, a reference, no copy for the token's auditor",
            _two(bob, carol),
            _vs(12, 13),
            1,
            PAY_REF
        );
        _kemRecords();
        Pay memory p = _payFee(300, 30, 5);
        (p.payId, p.env[0], p.version[0]) = (PAY_REF, _env1680(1), 3);
        _taxPay("taxed: bob 300, tax 30, hidden fee 5, a reference, an envelope, no copy for the token's auditor", p);
        _hidden("pool payout: bob 601, by pointer, a reference, no copy for the token's auditor", 601, PAY_REF, true);
        p.n = 400;
        _poolTax(
            "pool taxed: bob 400, tax 30, hidden fee 5, a reference, an envelope, no copy for the token's auditor", p
        );
        audOut = false;
    }

    // ------------------------------------------------------------------ the requests

    function _tail() internal pure returns (string memory) {
        return string.concat(", ", _k("tableBits", "18"), ", ", _k("boundBits", "20"), "}");
    }

    /// The pool's record of `nf`: its credit's words and code, and for a taxed payment the tax record's six words.
    function _poolWords(bytes32 nf, uint8 form) internal view returns (string memory s) {
        uint256 at = uint256(keccak256(abi.encode(nf, POOL + (form == 4 ? 173 : 174))));
        bytes32 w = _load(at);
        if (form == 5) {
            uint256 t = uint256(keccak256(abi.encode(nf, POOL + 175)));
            s = string.concat(_slots("creditWords", address(tok), at, 1), _slots("taxWords", address(tok), t, 6));
        } else {
            s = string.concat(
                string.concat(", ", _k("creditWords", "[{"), _k("slot", _hx32(bytes32(at))), ", "),
                string.concat(_k("word", _hx32(w)), "}, ", _bytesWords(at + 1, true), "]"),
                _slots("payIdWords", address(tok), _map(nf, 28), 1)
            );
        }
        return string.concat(s, _blobOf("blob", w));
    }

    /// C's request of entry `i`.
    function _second(uint256 i, bytes32 reader) internal view returns (string memory s) {
        bytes32 ref = ents[i].ref;
        uint8 form = more[i].form;
        uint256 at = uint256(keccak256(abi.encode(_map(cUA, 29)))) + uint64(uint256(_load(_map(ref, 27))));
        s = string.concat(
            string.concat(_where(reader), ", ", _k("entryRef", _hx32(ref)), _secondWords(ref)),
            _slots("listWords", address(tok), at, 1)
        );
        if (form > 3) return string.concat(s, _poolWords(ref, form), _tail());
        s = string.concat(s, _entryOf(ref), _slots("taxWords", address(tok), _map(ref, 18), 3));
        if (form == 1) s = string.concat(s, _slots("payIdWords", address(tok), _map(ref, 28), 1));
        return string.concat(s, _secondTax(ref), _tail());
    }

    /// The built reader's request of entry `i`: the token's auditor's of a transfer, the payee's of a pool payout.
    function _built(uint256 i, bytes32 reader) internal view returns (string memory) {
        bytes32 ref = ents[i].ref;
        if (more[i].form < 4) return _request(_read(ents[i], XAUD, ROOT + 5));
        string memory s = string.concat(_where(reader), ", ", _k("nf", _hx32(ref)), _secondWords(ref));
        s = string.concat(s, _poolWords(ref, more[i].form));
        if (more[i].form == 5) {
            s = string.concat(s, _blobOf("envelopeBlob", _load(uint256(keccak256(abi.encode(ref, POOL + 175)))) >> 16));
        }
        return string.concat(s, _tail());
    }

    function _command(uint256 i) internal view returns (string memory) {
        return more[i].form < 4 ? "auditorRead" : more[i].form == 4 ? "poolCredit" : "poolTaxed";
    }

    /// C's answer: the copies it holds are every leg's of a transfer and the payee's alone of the other forms.
    function _secondAnswer(uint256 i) internal view returns (string memory s) {
        Ent storage e = ents[i];
        IZetherSecondAuditor.SecondAuditorRecord memory x = _s2().secondAuditorOf(e.ref);
        s = string.concat(
            string.concat("{", _k("entryRef", _hx32(e.ref)), ", ", _k("form", vm.toString(x.form)), ", "),
            string.concat(_k("landedBlock", vm.toString(x.landedBlock)), ", ", _k("payId", _hx32(x.payId)), ", "),
            _k("payer", "")
        );
        if (x.pool) {
            s = string.concat(s, "null");
        } else {
            (bytes32 from, uint64 n) = tok.entryOrigin(e.ref);
            s = string.concat(s, "{", _k("ua", _hx32(from)), ", ", _k("sendCounter", vm.toString(n)), "}");
        }
        s = string.concat(s, ", ", _k("legs", "["));
        for (uint256 j; j < _copies(i); ++j) {
            s = string.concat(
                s,
                string.concat(j == 0 ? "{" : ", {", _k("toUA", _hx32(e.to[j])), ", "),
                string.concat(_k("amount", _q(vm.toString(e.amounts[j]))), "}")
            );
        }
        return string.concat(s, "]}");
    }

    function _copies(uint256 i) internal view returns (uint256) {
        return more[i].form == 1 ? ents[i].to.length : 1;
    }

    function _builtAnswer(uint256 i) internal view returns (string memory) {
        Ent storage e = ents[i];
        if (more[i].form < 4) return _answer(e, _read(e, XAUD, ROOT + 5));
        return string.concat(
            string.concat("{", _k("nf", _hx32(e.ref)), ", ", _k("keyEpoch", vm.toString(uint256(more[i].epoch))), ", "),
            string.concat(_k("amount", _q(vm.toString(e.amounts[0]))), "}")
        );
    }

    /// The tax record of a taxed payment with C is `secondAuditorTaxedEntry`'s; `taxedEntry` holds none.
    function _tax(Ent storage e) internal view override returns (string memory) {
        IZetherTaxToken.TaxedEntry memory t = _s().secondAuditorTaxedEntry(e.ref);
        if (t.taxClass == 0) return "null";
        return string.concat(
            string.concat("{", _k("taxClass", vm.toString(uint256(t.taxClass))), ", ", _k("payer", _hx32(t.fromUA))),
            string.concat(", ", _k("payee", _hx32(e.to[0])), ", ", _k("taxAccount", _hx32(e.to[1])), ", "),
            string.concat(_k("feePayee", t.feeLeg ? _hx32(e.to[2]) : "null"), ", ", _k("payId", _hx32(t.payId)), "}")
        );
    }

    // ------------------------------------------------------------------ the rows

    function _line(string memory s) internal {
        out = string.concat(out, s, "\n");
    }

    function _name(uint256 i, string memory cmd) internal view returns (string memory) {
        return string.concat(ents[i].name, ": ", cmd);
    }

    function _accept(uint256 i, string memory cmd, string memory key, string memory req, string memory ans, bool last)
        internal
    {
        _line(
            string.concat("{", _k("name", _q(_name(i, cmd))), ", ", _k("cmd", _q(cmd)), ", ", _k("key", _q(key)), ",")
        );
        _line(string.concat(_k("request", req), ","));
        _line(string.concat(_k("answer", ans), last ? "}" : "},"));
    }

    function _refuse(uint256 i, string memory cmd, string memory key, string memory why, string memory req, bool last)
        internal
    {
        _line(
            string.concat(
                string.concat(
                    "{", _k("name", _q(string.concat(_name(i, cmd), ", ", why))), ", ", _k("cmd", _q(cmd)), ", "
                ),
                string.concat(_k("key", _q(key)), ", ", _k("twin", _q(_name(i, cmd))), ",")
            )
        );
        _line(string.concat(_k("request", req), ","));
        _line(string.concat(_k("error", _q("UAArgument")), last ? "}" : "},"));
    }

    /// `f()` with the two second-auditor words of entry `i` answered 0.
    function _zeroed(uint256 i, bool built) internal returns (string memory s) {
        bytes32 ref = ents[i].ref;
        string memory two = _secondWords(ref);
        s = built ? _built(i, bId) : _second(i, cUA);
        string memory none = string.concat(
            string.concat(", ", _k("entrySecondAuditor", _hx32(0))),
            string.concat(", ", _k("entrySecondAuditorMeta", _hx32(0)))
        );
        string memory z = vm.replace(s, two, none);
        assertTrue(keccak256(bytes(z)) != keccak256(bytes(s)), "the two words");
        return z;
    }

    function _rows() internal {
        uint256 n = ents.length;
        _line("\"reads\": [");
        for (uint256 i; i < n; ++i) {
            _accept(i, "secondAuditorRead", "dave", _second(i, cUA), _secondAnswer(i), false);
        }
        for (uint256 i; i < n; ++i) {
            if (more[i].form < 4 && !more[i].copy) continue; // no copy to read: refused below
            string memory key = more[i].form < 4 ? "auditor" : "bob";
            _accept(i, _command(i), key, _built(i, bId), _builtAnswer(i), i + 1 == n);
        }
        _line("], \"refused\": [");
        for (uint256 i; i < n; ++i) {
            _refuse(i, "secondAuditorRead", "dave", "the two words answered 0", _zeroed(i, false), false);
            string memory req = _second(i, _uaOfKey(XAUD));
            _refuse(i, "secondAuditorRead", "auditor", "read by the token's auditor", req, false);
        }
        for (uint256 i; i < n; ++i) {
            if (more[i].form < 4 && !more[i].copy) continue;
            string memory key = more[i].form < 4 ? "auditor" : "bob";
            _refuse(i, _command(i), key, "the two words answered 0", _zeroed(i, true), i + 1 == n);
        }
        _line("], \"openings\": [");
    }

    /// C's opening of leg `j` of entry `i`, which `ZetherDisclosure` accepts for the amount and refuses for another.
    function _opening(uint256 i, uint256 j, bool last) internal {
        Ent storage e = ents[i];
        (bytes memory ct,) = dis.transferCiphertext(address(tok), e.ref, j);
        uint256 v = e.amounts[j];
        (bytes memory a1, bytes memory a2, uint256 z) =
            abi.decode(_cpOpening(tok, XD, e.ref, j, v, K, abi.encode(_zPoint(ct, 384))), (bytes, bytes, uint256));
        bytes memory o = abi.encode(chloe.y, a1, a2, z);
        assertTrue(_vta(tok, e.ref, j, v, K, o), "the contract accepts it");
        assertFalse(_vta(tok, e.ref, j, v + 1, K, o));
        _line(
            string.concat(
                string.concat(
                    "{", _k("row", _q(_name(i, "secondAuditorRead"))), ", ", _k("index", vm.toString(j)), ", "
                ),
                string.concat(_k("kind", vm.toString(uint8(K))), ", ", _k("amount", _q(vm.toString(v))), ", "),
                string.concat(_k("opening", _hx(o)), last ? "}" : "},")
            )
        );
    }

    /// The spend log's own word of each pool payout (`nullifiers[nf]`), whose low byte is its kind: 5 and 6.
    function _spends() internal {
        _line("], \"spends\": [");
        uint256 n = ents.length;
        for (uint256 i; i < n; ++i) {
            if (more[i].form < 4) continue;
            bytes32 nf = ents[i].ref;
            uint8 kind = IZetherPool(address(tok)).poolNullifier(nf).kind;
            uint256 at = uint256(keccak256(abi.encode(nf, POOL + 69)));
            assertEq(uint256(uint8(uint256(_load(at)))), kind, "the word's low byte");
            string memory s =
                string.concat("{", _k("row", _q(_name(i, "secondAuditorRead"))), ", ", _k("nf", _hx32(nf)));
            s = string.concat(
                s, ", ", _k("kind", vm.toString(uint256(kind))), _slots("nullifierWords", address(tok), at, 1)
            );
            _line(string.concat(s, i + 1 == n ? "}]}" : "},"));
        }
    }

    function test_secondAuditorStateVectors() public {
        _payAll();
        _line(
            string.concat(
                string.concat(_k("family", _q("evm")), ", ", _k("chainId", vm.toString(block.chainid)), ", "),
                string.concat(_k("chainUid", _hx32(tok.chainUid())), ", "),
                string.concat(_k("token", _q(vm.toString(abi.encodePacked(address(tok))))), ","),
                string.concat(_k("secondAuditorUA", _hx32(cUA)), ",")
            )
        );
        _rows();
        uint256 n = ents.length;
        for (uint256 i; i < n; ++i) {
            if (more[i].form > 3) continue;
            for (uint256 j; j < _copies(i); ++j) {
                _opening(i, j, i == 5);
            }
        }
        _spends();
        path = string.concat(vm.projectRoot(), "/../vectors/zether/state_second_auditor.json");
        if (!vm.envOr("STATE_VECTORS", false)) {
            string[] memory p = vm.split(vm.readFile(path), "\n\"family\": ");
            assertEq(string.concat("\"family\": ", p[1]), out, "the file is this build's");
            return;
        }
        string memory commit = vm.envString("CONTRACT_COMMIT");
        string memory c = "smartcontracts/evm/test/zether/ZetherSecondAuditorStateVectors.t.sol at contract commit ";
        c = string.concat(
            c,
            commit,
            " (STATE_VECTORS=1); forms 1 and 3 with real proofs, 4 and 5 by the libraries' writers; UNAUDITED"
        );
        vm.writeFile(
            path, string.concat("{", _k("_comment", _q(c)), ",\n", _k("contractCommit", _q(commit)), ",\n", out)
        );
    }
}
