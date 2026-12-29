// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {stdJson} from "forge-std/StdJson.sol";
import {IZetherToken} from "../../../src/zether/IZetherToken.sol";
import {G1Bls12381} from "../../../src/zether/ZetherCurves.sol";
import {ZetherTranscript} from "../../../src/zether/ZetherTranscript.sol";
import {ZetherTypes} from "../../../src/zether/ZetherTypes.sol";
import {IZetherPool} from "../../../src/zether/pool/IZetherPool.sol";
import {IZetherPoolVerifier} from "../../../src/zether/pool/IZetherPoolVerifier.sol";
import {ZetherPoolLib as L} from "../../../src/zether/pool/ZetherPoolLib.sol";
import {ZetherPoolTypes as T} from "../../../src/zether/pool/ZetherPoolTypes.sol";
import {ZetherPoolSecondAuditorTypes as S} from "../../../src/zether/pool/ZetherPoolSecondAuditorTypes.sol";
import {ZetherPoolSecondAuditorVerifier as V} from "../../../src/zether/pool/ZetherPoolSecondAuditorVerifier.sol";
import {PoolSigmaHarness} from "./harness/PoolSigmaHarness.sol";
import {PoolVerifierTwin} from "./harness/PoolVerifierTwin.sol";
import {Aud2Vectors} from "../helpers/Aud2Vectors.sol";

/// @notice The pool's hidden withdraw with a second auditor (spec 2026-12-27-second-auditor SAU-0013, SAU-0033; plan Z4)
///         against every row of `aud2_credit.json` and `aud2_credit_negative.json`: the digest, the built proof verifier under
///         its `ctx`, the credit's link, the built opening proofs and auditor link. Each negative is shown to break the one
///         line or rule it names, by the lines worked out here apart from the verifier. UNAUDITED code.
contract PoolSecondAuditorCreditTest is Aud2Vectors {
    using stdJson for string;

    struct Row {
        uint8 id;
        L.Dom d;
        bytes32 digest;
        S.CreditStatementSecondAuditor w;
        L.Bases b;
        S.ZetherPoolCreditSecondAuditor c;
        S.ZetherPoolCreditSigmaSecondAuditor s;
        uint256[] x; // the circuit's public inputs
        bytes proof;
    }

    PoolVerifierTwin plonk;
    PoolSigmaHarness built;
    string good;
    string bad;
    string keys;

    function setUp() public {
        plonk = new PoolVerifierTwin(address(0x0b), address(0x0c), address(0x0f));
        built = new PoolSigmaHarness();
        string memory dir = string.concat(vm.projectRoot(), "/../vectors/zether-pool/");
        good = vm.readFile(string.concat(dir, "aud2_credit.json"));
        bad = vm.readFile(string.concat(dir, "aud2_credit_negative.json"));
        keys = vm.readFile(string.concat(dir, "keys.json"));
    }

    // ------------------------------------------------------------------ loaders

    function _g1(bytes memory b) internal pure returns (IZetherToken.G1 memory) {
        require(b.length == P, "G1");
        return abi.decode(b, (IZetherToken.G1));
    }

    function _p(string memory j, string memory a, string memory b) internal pure returns (IZetherToken.G1 memory) {
        return _g1(j.readBytes(string.concat(a, b)));
    }

    function _u(string memory j, string memory a, string memory b) internal pure returns (uint256) {
        return j.readUint(string.concat(a, b));
    }

    function _w(string memory j, string memory a, string memory b) internal pure returns (bytes32) {
        return j.readBytes32(string.concat(a, b));
    }

    /// Column `col` of circuit `id`'s committed values, from its key row: its own base, then the shared two.
    function _bases(uint8 id, uint256 col) internal view returns (L.Bases memory b) {
        bytes memory x = keys.readBytes(_k(".rows", id, ".bases"));
        uint256 n = _word(x, 0) >> 224;
        require(col < n, "column");
        b.b1 = _g1(_part(x, 4 + 133 * col + 5));
        b.b2 = _g1(_part(x, 4 + 133 * n));
        b.b3 = _g1(_part(x, 4 + 133 * n + P));
    }

    function _part(bytes memory x, uint256 at) internal pure returns (bytes memory) {
        return _cut(x, at, P);
    }

    function _load(string memory j, uint256 i) internal view returns (Row memory r) {
        string memory at = _k(".rows", i, "");
        r.id = uint8(_u(j, at, ".circuitId"));
        r.d = L.Dom(
            _w(j, at, ".domain.chainUid"),
            _u(j, at, ".domain.chainId"),
            j.readAddress(string.concat(at, ".domain.token"))
        );
        r.b = _bases(r.id, 0);
        r.w = _statement(j, string.concat(at, ".statement"));
        r.c = _credit(j, string.concat(at, ".credit"));
        r.s = _sigma(j, string.concat(at, ".credit.sigma"));
        r.proof = j.readBytes(string.concat(at, ".proof"));
        bytes32[] memory x = j.readBytes32Array(string.concat(at, ".public"));
        r.x = new uint256[](x.length);
        for (uint256 k; k < x.length; ++k) {
            r.x[k] = uint256(x[k]);
        }
        r.digest = _digest(j, at, r);
    }

    function _statement(string memory j, string memory at)
        internal
        pure
        returns (S.CreditStatementSecondAuditor memory w)
    {
        w.yRcpt = _p(j, at, ".Y_rcpt");
        w.recipient = _w(j, at, ".recipient");
        if (j.readBool(string.concat(at, ".creditCopy"))) w.yA = _p(j, at, ".Y_a");
        w.keyEpoch = uint64(_u(j, at, ".keyEpoch"));
        w.yC = _p(j, at, ".Y_c");
        w.secondAuditorUA = _w(j, at, ".secondAuditorUA");
    }

    function _credit(string memory j, string memory at) internal pure returns (S.ZetherPoolCreditSecondAuditor memory) {
        return S.ZetherPoolCreditSecondAuditor(
            _p(j, at, ".cW"),
            _p(j, at, ".dW"),
            _p(j, at, ".cWa"),
            _p(j, at, ".dWa"),
            _p(j, at, ".cCpW"),
            _p(j, at, ".cWa2")
        );
    }

    function _sigma(string memory j, string memory at)
        internal
        pure
        returns (S.ZetherPoolCreditSigmaSecondAuditor memory s)
    {
        (s.a1, s.a2, s.a3) = (_p(j, at, ".a[0]"), _p(j, at, ".a[1]"), _p(j, at, ".a[2]"));
        (s.a4, s.a5, s.a6) = (_p(j, at, ".a[3]"), _p(j, at, ".a[4]"), _p(j, at, ".a6"));
        (s.zW, s.zS, s.zT) = (_u(j, at, ".zW"), _u(j, at, ".zS"), _u(j, at, ".zT"));
        (s.zR0, s.zR1) = (_u(j, at, ".zR0"), _u(j, at, ".zR1"));
        s.pok = _pok(j, string.concat(at, ".pok"));
    }

    function _pok(string memory j, string memory at) internal pure returns (T.ZetherPoolOpeningPok memory) {
        return T.ZetherPoolOpeningPok(_p(j, at, ".a"), _u(j, at, ".zV"), _u(j, at, ".zR0"), _u(j, at, ".zR1"));
    }

    /// The statement digest from the row's named fields, as an entry builds it (SAU-0033), under the token's domain.
    function _digest(string memory j, string memory at, Row memory r) internal view returns (bytes32) {
        string memory st = string.concat(at, ".statement");
        S.ZetherPoolWithdrawHiddenSecondAuditor memory w;
        w.chainUid = r.d.chainUid;
        (w.root, w.aspRoot, w.nullifier) = (_w(j, st, ".root"), _w(j, st, ".aspRoot"), _w(j, st, ".nullifier"));
        (w.changeLeaf, w.recipient, w.wMemo) = (_w(j, st, ".changeLeaf"), r.w.recipient, _w(j, st, ".wMemo"));
        (w.relayer, w.fee, w.validUntilBlock) =
        (_w(j, st, ".relayer"), uint64(_u(j, st, ".fee")), uint64(_u(j, st, ".validUntilBlock")));
        (w.secondAuditorUA, w.payId) = (r.w.secondAuditorUA, _w(j, st, ".payId"));
        bytes32 link;
        if (vm.keyExistsJson(j, string.concat(at, ".link"))) {
            string memory l = string.concat(at, ".link");
            link = keccak256(abi.encode(_p(j, l, ".cA"), _p(j, l, ".dA"), _p(j, l, ".cCp")));
        }
        bytes32 separator = keccak256(
            abi.encode(
                keccak256(
                    "EIP712Domain(string name,string version,uint256 chainId,address verifyingContract,bytes32 salt)"
                ),
                keccak256("SCaaS ZetherToken"),
                keccak256("1"),
                r.d.chainId,
                r.d.token,
                r.d.chainUid
            )
        );
        return V.withdrawHiddenDigest(separator, w, r.c, _w(j, st, ".deliveryHash"), link);
    }

    // ------------------------------------------------------------------ calls

    function _verify(Row memory r) internal view {
        V.verifyCredit(r.d, r.digest, r.w, r.b, r.c, r.s);
    }

    /// The link's answer: 0 when it holds, else the error's selector.
    function _answer(Row memory r) internal view returns (bytes4 e) {
        try this.linked(r) {}
        catch (bytes memory b) {
            e = bytes4(b);
        }
    }

    function linked(Row memory r) external view {
        _verify(r);
    }

    /// The built proof verifier under `stmt`'s `ctx`.
    function _plonk(Row memory r, IZetherToken.G1[] memory cols, bytes32 stmt) internal view returns (bool ok) {
        r.x[5] = uint256(stmt) % R;
        try plonk.verify(r.id, r.x, cols, r.proof) {
            ok = true;
        } catch (bytes memory b) {
            assertEq(bytes4(b), IZetherPoolVerifier.BadProof.selector, "BadProof");
        }
    }

    // ------------------------------------------------------------------ the positives

    /// Every row as its entry will check it: the digest from the named fields, the built proof verifier under that `ctx`,
    /// the credit's link, the built opening proof of `cCpW`; with the link on, the built auditor link and its opening proof.
    function test_aud2_everyRowVerifies() public view {
        uint256 n = _count(good, ".rows");
        assertEq(n, 5, "the file's rows");
        for (uint256 i; i < n; ++i) {
            Row memory r = _load(good, i);
            string memory at = _k(".rows", i, "");
            bool on = r.id & 1 == 1;
            IZetherToken.G1[] memory cols = new IZetherToken.G1[](on ? 2 : 1);
            cols[0] = r.c.cCpW;
            if (on) cols[1] = _p(good, at, ".link.cCp");
            assertEq(r.digest, _w(good, at, ".digest"), "SAU-0033's digest");
            assertEq(uint256(r.digest) % R, uint256(_w(good, at, ".ctx")), "ctx");
            assertEq(r.x[5], uint256(r.digest) % R, "the circuit's ctx");
            assertTrue(_plonk(r, cols, r.digest), "the proof");
            _verify(r);
            built.verifyPok(r.d, r.digest, 2, keccak256(r.proof), r.b, r.c.cCpW, r.s.pok);
            if (on) _auditorLink(r, string.concat(at, ".link"), _p(good, at, ".statement.Y_a"));
            assertEq(r.digest >= bytes32(R), good.readBool(string.concat(at, ".digestAtLeastR")), "digest at least r");
            // the record C reads: Y_rcpt cW dW cWa dWa cWa2 (SAU-0034)
            assertEq(
                abi.encode(r.w.yRcpt, r.c.cW, r.c.dW, r.c.cWa, r.c.dWa, r.c.cWa2),
                good.readBytes(string.concat(at, ".creditRecord")),
                "the record"
            );
        }
    }

    function _auditorLink(Row memory r, string memory at, IZetherToken.G1 memory yA) internal view {
        T.ZetherPoolAuditorLink memory l;
        (l.cA, l.dA, l.cCp) = (_p(good, at, ".cA"), _p(good, at, ".dA"), _p(good, at, ".cCp"));
        (l.a1, l.a2, l.a3) = (_p(good, at, ".a1"), _p(good, at, ".a2"), _p(good, at, ".a3"));
        (l.zL, l.zT, l.zR0, l.zR1) =
        (_u(good, at, ".zL"), _u(good, at, ".zT"), _u(good, at, ".zR0"), _u(good, at, ".zR1"));
        l.pok = _pok(good, string.concat(at, ".pok"));
        L.Bases memory b = _bases(r.id, 1);
        built.verifyAudit(r.d, r.digest, yA, r.w.keyEpoch, b, l);
        built.verifyPok(r.d, r.digest, 3, keccak256(r.proof), b, l.cCp, l.pok);
    }

    /// The transcript is the file's, absorb by absorb, to the challenge; the init string is this form's.
    function test_aud2_transcript() public view {
        for (uint256 i; i < 5; ++i) {
            Row memory r = _load(good, i);
            string memory at = _k(".rows", i, ".creditTranscript");
            assertEq(good.readString(string.concat(at, ".init")), "SCAAS-ZETHER-POOL-CREDIT-AUD2-V1", "init");
            bytes32 st = V._state(r.d, r.digest, r.w, r.b, r.c, r.s);
            assertEq(st, _w(good, at, ".absorbs[25].st"), "the last absorb");
            assertFalse(vm.keyExistsJson(good, string.concat(at, ".absorbs[26]")), "no absorb after a6");
            (bytes32 st2, uint256 e) = ZetherTranscript.challenge(st, "e", R);
            assertEq(st2, _w(good, at, ".stAfterChallenge"), "the state after e");
            assertEq(e, _u(good, at, ".e"), "e");
        }
    }

    /// A row's link holds for its own statement alone: each word and key changed in turn is refused (the reference's bytes
    /// bind it, SAU-0013), the row as it stands beside it.
    function test_aud2_statementBound() public view {
        for (uint256 i; i < 2; ++i) {
            Row memory r = _load(good, i);
            _verify(r);
            r.d.chainUid ^= bytes32(uint256(1));
            _refuses(r, "chainUid");
            r.d.chainUid ^= bytes32(uint256(1));
            r.d.chainId ^= 1;
            _refuses(r, "chainid");
            r.d.chainId ^= 1;
            r.d.token = address(uint160(r.d.token) ^ 1);
            _refuses(r, "token");
            r.d.token = address(uint160(r.d.token) ^ 1);
            r.digest = bytes32(uint256(r.digest) % R ^ (i == 0 ? 0 : 1)); // row 0's is at least r: absorbed whole
            _refuses(r, "stmt");
            r.digest = _w(good, _k(".rows", i, ""), ".digest");
            r.w.recipient ^= bytes32(uint256(1));
            _refuses(r, "recipient");
            r.w.recipient ^= bytes32(uint256(1));
            r.w.keyEpoch ^= 1;
            _refuses(r, "keyEpoch");
            r.w.keyEpoch ^= 1;
            r.w.yC = _g1(G1Bls12381.mulBase(7));
            r.w.secondAuditorUA = ZetherTypes.UA.unwrap(ZetherTypes.toUA(abi.encode(r.w.yC)));
            _refuses(r, "another C");
        }
    }

    function _refuses(Row memory r, string memory what) internal view {
        assertEq(_answer(r), IZetherPool.BadCreditSigma.selector, what);
    }

    // ------------------------------------------------------------------ the negatives

    /// Every row of the file refused with the error it names. A row of another statement or form is refused by the built proof
    /// verifier; every other row passes that verifier and the opening proof, and breaks exactly the one line or rule it names.
    function test_aud2_negatives() public {
        uint256 n = _count(bad, ".rows");
        assertEq(n, 24, "the file's rows");
        uint256 proofs;
        for (uint256 i; i < n; ++i) {
            Row memory r = _load(bad, i);
            string memory at = _k(".rows", i, "");
            string memory name = bad.readString(string.concat(at, ".name"));
            string memory by = bad.readString(string.concat(at, ".refusedBy"));
            IZetherToken.G1[] memory cols = new IZetherToken.G1[](1);
            cols[0] = r.c.cCpW;
            bytes32 made = _w(bad, at, ".digest"); // the one the proof was made for
            if (_same(by, "BadProof")) {
                assertTrue(_plonk(r, cols, made), string.concat(name, ": the control, its own statement"));
                assertTrue(made != r.digest, string.concat(name, ": another statement"));
                assertFalse(_plonk(r, cols, r.digest), name);
                ++proofs;
                continue;
            }
            assertEq(r.digest, made, string.concat(name, ": SAU-0033's digest"));
            assertTrue(_plonk(r, cols, r.digest), string.concat(name, ": the proof holds"));
            built.verifyPok(r.d, r.digest, 2, keccak256(r.proof), r.b, r.c.cCpW, r.s.pok);
            assertEq(
                _answer(r),
                _same(by, "BadCredit") ? IZetherPool.BadCredit.selector : IZetherPool.BadCreditSigma.selector,
                name
            );
            string memory at_ = string.concat(at, ".refusedAt");
            _breaks(r);
            assertEq(rules.length, 1, string.concat(name, ": one line or rule"));
            assertEq(
                rules[0],
                bad.readString(vm.keyExistsJson(bad, at_) ? at_ : string.concat(at, ".refusedRule")),
                string.concat(name, ": the one it names")
            );
        }
        assertEq(proofs, 4, "rows of another statement");
    }

    /// The controls of the reading above: no positive row breaks a line or a rule.
    function test_aud2_positivesBreakNothing() public {
        for (uint256 i; i < 5; ++i) {
            _breaks(_load(good, i));
            assertEq(rules.length, 0, "nothing broken");
        }
    }

    /// Into `rules`: what `r` breaks, line by line and rule by rule, under the file's names.
    function _breaks(Row memory r) internal {
        delete rules;
        delete names;
        delete left;
        (, uint256 e) = ZetherTranscript.challenge(V._state(r.d, r.digest, r.w, r.b, r.c, r.s), "e", R);
        bytes memory g = G1Bls12381.generator();
        bytes memory o = new bytes(P);
        (bytes memory yR, bytes memory yA, bytes memory yC) =
            (abi.encode(r.w.yRcpt), abi.encode(r.w.yA), abi.encode(r.w.yC));
        _line("credit 1 cW", [g, yR], [r.s.zW, r.s.zS], abi.encode(r.c.cW), e, abi.encode(r.s.a2));
        _line("credit 2 dW", [g, o], [r.s.zS, 0], abi.encode(r.c.dW), e, abi.encode(r.s.a1));
        if (!_isO(yA)) {
            _line("credit 3 cWa", [g, yA], [r.s.zW, r.s.zT], abi.encode(r.c.cWa), e, abi.encode(r.s.a4));
        }
        _line("credit 4 dWa", [g, o], [r.s.zT, 0], abi.encode(r.c.dWa), e, abi.encode(r.s.a3));
        bytes memory b = _mul(abi.encode(r.b.b3), r.s.zR1);
        _line(
            "credit 5 cCpW",
            [abi.encode(r.b.b1), abi.encode(r.b.b2)],
            [r.s.zW, r.s.zR0],
            abi.encode(r.c.cCpW),
            e,
            G1Bls12381.sub(abi.encode(r.s.a5), b)
        );
        _line("credit 6 cWa2", [g, yC], [r.s.zW, r.s.zT], abi.encode(r.c.cWa2), e, abi.encode(r.s.a6));
        uint256[] memory x = _broken();
        for (uint256 i; i < x.length; ++i) {
            rules.push(names[x[i]]);
        }
        _rule(
            _isO(yC) || _eq(yC, yR) || _eq(yC, yA)
                || ZetherTypes.UA.unwrap(ZetherTypes.toUA(yC)) != r.w.secondAuditorUA,
            "SecondKey"
        );
        _rule(_isO(abi.encode(r.c.dWa)), "DWaZero");
        _rule(_isO(abi.encode(r.c.cWa2)), "CWa2Zero");
        _rule(_isO(abi.encode(r.s.a3)), "A3Zero");
        _rule(_isO(abi.encode(r.s.a6)), "A6Zero");
        _rule(_isO(abi.encode(r.s.a4)) != _isO(yA), "A4Presence");
    }

    /// Line 5, which no row of the file breaks alone: `zR0` stands in it alone and in no absorb.
    function test_aud2_commitmentLine() public {
        for (uint256 i; i < 2; ++i) {
            Row memory r = _load(good, i);
            r.s.zR0 = addmod(r.s.zR0, 1, R);
            _refuses(r, "zR0");
            _breaks(r);
            assertEq(rules.length, 1);
            assertEq(rules[0], "credit 5 cCpW");
        }
    }

    // ------------------------------------------------------------------ refusals by the points' bytes and the words

    /// A row's gas from the first equation on: what a refusal before the transcript stays under.
    uint256 constant EARLY = 40_000;

    function _early(Row memory r) internal view returns (bool, bytes4 e) {
        uint256 g = gasleft();
        e = _answer(r);
        return (g - gasleft() < EARLY, e);
    }

    /// `O` in the place of each point, and a scalar's other name `z + r`, refused before the transcript; beside each the same
    /// point as another one, which only an equation refuses.
    function test_aud2_identitiesAndAliases() public view {
        IZetherToken.G1 memory o;
        IZetherToken.G1 memory other = _g1(G1Bls12381.mulBase(7));
        for (uint256 i; i < 2; ++i) {
            Row memory r = _load(good, i);
            (bool early, bytes4 e) = _early(r);
            assertTrue(!early && e == 0, "the control");
            IZetherToken.G1[12] memory p =
                [r.c.dW, r.c.cCpW, r.c.dWa, r.c.cWa2, r.c.cW, r.s.a1, r.s.a2, r.s.a3, r.s.a5, r.s.a6, r.c.cWa, r.s.a4];
            for (uint256 k; k < 12; ++k) {
                bytes memory was = abi.encode(p[k]);
                bool absent = _isO(was);
                assertEq(absent, i == 1 && k > 9, "the state's copy");
                // a copy without the state's auditor is refused as its absence is with it
                _set(p[k], absent ? other : o);
                (early, e) = _early(r);
                assertTrue(early, vm.toString(k));
                assertEq(e, k < 4 ? IZetherPool.BadCredit.selector : IZetherPool.BadCreditSigma.selector);
                if (!absent) {
                    _set(p[k], other);
                    (early, e) = _early(r);
                    assertTrue(!early && e == IZetherPool.BadCreditSigma.selector, "another point");
                }
                _set(p[k], _g1(was));
            }
            uint256[5] memory z = [r.s.zW, r.s.zS, r.s.zT, r.s.zR0, r.s.zR1];
            for (uint256 k; k < 5; ++k) {
                z[k] += R; // the same residue: every equation would hold
                (r.s.zW, r.s.zS, r.s.zT, r.s.zR0, r.s.zR1) = (z[0], z[1], z[2], z[3], z[4]);
                (early, e) = _early(r);
                assertTrue(early && e == IZetherPool.BadCreditSigma.selector, "z + r");
                z[k] -= R;
            }
        }
    }

    /// A point outside the group in the place of `cWa2`: an equation's MSM refuses it, no byte rule does.
    function test_aud2_pointsOutsideTheGroup() public view {
        for (uint256 y = 1; y < 3; ++y) {
            Row memory r = _load(good, 0);
            r.c.cWa2 = _g1(_outside(y));
            (bool early, bytes4 e) = _early(r);
            assertTrue(!early && e == IZetherPool.BadCreditSigma.selector, "BadCreditSigma from an equation");
        }
    }

    function _set(IZetherToken.G1 memory p, IZetherToken.G1 memory q) internal pure {
        (p.x0, p.x1, p.y0, p.y1) = (q.x0, q.x1, q.y0, q.y1);
    }

    /// The link's own gas (the call to the linked library included), with the state's copy and without.
    function test_aud2_gas() public {
        for (uint256 i; i < 2; ++i) {
            Row memory r = _load(good, i);
            uint256 g = gasleft();
            _verify(r);
            emit log_named_uint(
                i == 0 ? "the credit's link, both auditors" : "the credit's link, C alone", g - gasleft()
            );
        }
    }
}
