// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {IZetherToken} from "../../../src/zether/IZetherToken.sol";
import {ZetherTranscript} from "../../../src/zether/ZetherTranscript.sol";
import {IZetherPool} from "../../../src/zether/pool/IZetherPool.sol";
import {ZetherPoolLib as L} from "../../../src/zether/pool/ZetherPoolLib.sol";
import {ZetherPoolTypes as T} from "../../../src/zether/pool/ZetherPoolTypes.sol";
import {PoolSigmaHarness} from "./harness/PoolSigmaHarness.sol";

/// @notice zether-pool L2 Task 10 (ZAP-0039, ZAP-0040, ZAP-0065, ZAP-0067, ZAP-0070): the Σ links and opening PoKs against L0's
///         `transcripts.json`, `sigma.json`, `pok.json` and `points.json`. UNAUDITED.
contract PoolSigmaTest is Test {
    uint256 constant R = 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001;
    /// A refused identity costs less than this: it is refused before the transcript and any precompile.
    uint256 constant ID_BOUND = 30_000;
    /// The gas of a refused call: a precompile that refuses its input keeps all the gas it was given (EIP-2537).
    uint256 constant CAP = 30_000_000;
    uint256 constant LAST = type(uint256).max;

    struct Dep {
        L.Dom d;
        bytes32 stmt;
        L.DepositLinkStmt p;
        L.Bases b;
        T.ZetherPoolSigma s;
    }

    struct Aud {
        L.Dom d;
        bytes32 stmt;
        IZetherToken.G1 yA;
        uint64 keyEpoch;
        L.Bases b;
        T.ZetherPoolAuditorLink l;
    }

    struct Cred {
        L.Dom d;
        bytes32 stmt;
        L.CreditLinkStmt w;
        L.Bases b;
        T.ZetherPoolCredit c;
        T.ZetherPoolCreditSigma s;
    }

    struct Pk {
        L.Dom d;
        bytes32 stmt;
        uint8 role;
        bytes32 proofHash;
        L.Bases b;
        IZetherToken.G1 cCp;
        T.ZetherPoolOpeningPok pok;
    }

    PoolSigmaHarness h;
    string sigma;
    string pokj;
    string keys;
    string points;
    string trans;

    function setUp() public {
        h = new PoolSigmaHarness();
        string memory dir = string.concat(vm.projectRoot(), "/../vectors/zether-pool/");
        sigma = vm.readFile(string.concat(dir, "sigma.json"));
        pokj = vm.readFile(string.concat(dir, "pok.json"));
        keys = vm.readFile(string.concat(dir, "keys.json"));
        points = vm.readFile(string.concat(dir, "points.json"));
        trans = vm.readFile(string.concat(dir, "transcripts.json"));
    }

    // ------------------------------------------------------------------ loaders

    function _g1(bytes memory b) internal pure returns (IZetherToken.G1 memory g) {
        require(b.length == 128, "G1");
        assembly ("memory-safe") {
            mstore(g, mload(add(b, 32)))
            mstore(add(g, 32), mload(add(b, 64)))
            mstore(add(g, 64), mload(add(b, 96)))
            mstore(add(g, 96), mload(add(b, 128)))
        }
    }

    function _p(string memory j, string memory k) internal pure returns (IZetherToken.G1 memory) {
        return _g1(vm.parseJsonBytes(j, k));
    }

    function _u(string memory j, string memory k) internal pure returns (uint256) {
        return vm.parseJsonUint(j, k);
    }

    function _b32(string memory j, string memory k) internal pure returns (bytes32) {
        return vm.parseJsonBytes32(j, k);
    }

    function _fix(string memory name) internal view returns (IZetherToken.G1 memory) {
        return _p(points, string.concat(".g1.", name));
    }

    function _dom(string memory j, string memory k) internal pure returns (L.Dom memory) {
        return L.Dom(
            _b32(j, string.concat(k, ".domain.chainUid")),
            _u(j, string.concat(k, ".domain.chainId")),
            vm.parseJsonAddress(j, string.concat(k, ".domain.token"))
        );
    }

    /// `u32be(n) ‖ (u8(role) ‖ u32be(row) ‖ G1(B_1))* ‖ G1(B_2) ‖ G1(B_3)` of circuit `c`'s key row, column `col`
    /// (`LAST`: the last column, the auditor link's `label`, ZAP-0064's order).
    function _bases(uint256 c, uint256 col) internal view returns (L.Bases memory b) {
        bytes memory x = vm.parseJsonBytes(keys, string.concat(".rows[", vm.toString(c), "].bases"));
        uint256 n = uint32(bytes4(_slice(x, 0, 4)));
        if (col == LAST) col = n - 1;
        require(col < n, "column");
        b.b1 = _g1(_slice(x, 4 + 133 * col + 5, 128));
        b.b2 = _g1(_slice(x, 4 + 133 * n, 128));
        b.b3 = _g1(_slice(x, 4 + 133 * n + 128, 128));
    }

    function _slice(bytes memory x, uint256 o, uint256 n) internal pure returns (bytes memory y) {
        y = new bytes(n);
        for (uint256 i; i < n; ++i) {
            y[i] = x[o + i];
        }
    }

    function _pok(string memory j, string memory k) internal pure returns (T.ZetherPoolOpeningPok memory) {
        return T.ZetherPoolOpeningPok(
            _p(j, string.concat(k, ".a")),
            _u(j, string.concat(k, ".zV")),
            _u(j, string.concat(k, ".zR0")),
            _u(j, string.concat(k, ".zR1"))
        );
    }

    function _pokBytes(bytes memory x) internal pure returns (T.ZetherPoolOpeningPok memory) {
        require(x.length == 224, "PoK bytes");
        return T.ZetherPoolOpeningPok(
            _g1(_slice(x, 0, 128)),
            uint256(bytes32(_slice(x, 128, 32))),
            uint256(bytes32(_slice(x, 160, 32))),
            uint256(bytes32(_slice(x, 192, 32)))
        );
    }

    function _dep(string memory k) internal view returns (Dep memory x) {
        string memory j = sigma;
        x.d = _dom(j, k);
        x.stmt = _b32(j, string.concat(k, ".D"));
        x.p = L.DepositLinkStmt(
            _p(j, string.concat(k, ".H_pool")),
            _p(j, string.concat(k, ".C_out")),
            _p(j, string.concat(k, ".D_out")),
            _b32(j, string.concat(k, ".leaf")),
            _b32(j, string.concat(k, ".label")),
            _b32(j, string.concat(k, ".depositor")),
            _b32(j, string.concat(k, ".entryRef"))
        );
        x.b = _bases(18, 0);
        string memory s = string.concat(k, ".sigma");
        x.s.cCp = _p(j, string.concat(k, ".cCp"));
        x.s.a1 = _p(j, string.concat(s, ".a1"));
        x.s.a2 = _p(j, string.concat(s, ".a2"));
        x.s.zV = _u(j, string.concat(s, ".zV"));
        x.s.zS = _u(j, string.concat(s, ".zS"));
        x.s.zR0 = _u(j, string.concat(s, ".zR0"));
        x.s.zR1 = _u(j, string.concat(s, ".zR1"));
        x.s.pok = _pok(j, string.concat(s, ".pok"));
    }

    function _aud(string memory k) internal view returns (Aud memory x) {
        string memory j = sigma;
        x.d = _dom(j, k);
        x.stmt = _b32(j, string.concat(k, ".digest"));
        x.yA = _p(j, string.concat(k, ".statement.Y_a"));
        x.keyEpoch = uint64(_u(j, string.concat(k, ".statement.keyEpoch")));
        x.b = _bases(_u(j, string.concat(k, ".circuitId")), LAST);
        string memory l = string.concat(k, ".link");
        x.l.cA = _p(j, string.concat(l, ".cA"));
        x.l.dA = _p(j, string.concat(l, ".dA"));
        x.l.cCp = _p(j, string.concat(l, ".cCp"));
        x.l.a1 = _p(j, string.concat(l, ".a1"));
        x.l.a2 = _p(j, string.concat(l, ".a2"));
        x.l.a3 = _p(j, string.concat(l, ".a3"));
        x.l.zL = _u(j, string.concat(l, ".zL"));
        x.l.zT = _u(j, string.concat(l, ".zT"));
        x.l.zR0 = _u(j, string.concat(l, ".zR0"));
        x.l.zR1 = _u(j, string.concat(l, ".zR1"));
        x.l.pok = _pok(j, string.concat(l, ".pok"));
    }

    function _cred(string memory k) internal view returns (Cred memory x) {
        string memory j = sigma;
        x.d = _dom(j, k);
        x.stmt = _b32(j, string.concat(k, ".digest"));
        x.w = L.CreditLinkStmt(
            _p(j, string.concat(k, ".statement.Y_rcpt")),
            _b32(j, string.concat(k, ".statement.recipient")),
            _p(j, string.concat(k, ".statement.Y_a")),
            uint64(_u(j, string.concat(k, ".statement.keyEpoch")))
        );
        x.b = _bases(_u(j, string.concat(k, ".circuitId")), 0);
        string memory c = string.concat(k, ".credit");
        x.c = T.ZetherPoolCredit(
            _p(j, string.concat(c, ".cW")),
            _p(j, string.concat(c, ".dW")),
            _p(j, string.concat(c, ".cWa")),
            _p(j, string.concat(c, ".dWa")),
            _p(j, string.concat(c, ".cCpW"))
        );
        string memory s = string.concat(c, ".sigma");
        x.s.a1 = _p(j, string.concat(s, ".a[0]"));
        x.s.a2 = _p(j, string.concat(s, ".a[1]"));
        x.s.a3 = _p(j, string.concat(s, ".a[2]"));
        x.s.a4 = _p(j, string.concat(s, ".a[3]"));
        x.s.a5 = _p(j, string.concat(s, ".a[4]"));
        x.s.zW = _u(j, string.concat(s, ".zW"));
        x.s.zS = _u(j, string.concat(s, ".zS"));
        x.s.zT = _u(j, string.concat(s, ".zT"));
        x.s.zR0 = _u(j, string.concat(s, ".zR0"));
        x.s.zR1 = _u(j, string.concat(s, ".zR1"));
        x.s.pok = _pok(j, string.concat(s, ".pok"));
    }

    /// `pok.json`'s role row `i` (0: the deposit's `v`, 1: the withdraw's `w`, 2: its `label`) over its call's proof.
    function _pk(uint256 i) internal view returns (Pk memory x) {
        string memory k = string.concat(".roles[", vm.toString(i), "]");
        x.role = uint8(_u(pokj, string.concat(k, ".role")));
        string memory call = x.role == 1 ? ".deposit" : ".withdraw";
        x.d = _dom(sigma, call);
        x.stmt = _b32(pokj, string.concat(k, ".digest"));
        x.proofHash = keccak256(vm.parseJsonBytes(sigma, string.concat(call, ".proof")));
        x.b = x.role == 1 ? _bases(18, 0) : _bases(9, x.role == 2 ? 0 : LAST);
        x.cCp = _p(pokj, string.concat(k, ".cCp"));
        x.pok = _pok(pokj, string.concat(k, ".pok"));
    }

    // ------------------------------------------------------------------ calls

    function _vDep(Dep memory x) internal view {
        h.verifyDeposit(x.d, x.stmt, x.p, x.b, x.s);
    }

    function _vAud(Aud memory x) internal view {
        h.verifyAudit(x.d, x.stmt, x.yA, x.keyEpoch, x.b, x.l);
    }

    function _vCred(Cred memory x) internal view {
        h.verifyCredit(x.d, x.stmt, x.w, x.b, x.c, x.s);
    }

    function _vPk(Pk memory x) internal view {
        h.verifyPok(x.d, x.stmt, x.role, x.proofHash, x.b, x.cCp, x.pok);
    }

    function _refDep(Dep memory x) internal {
        vm.expectRevert(IZetherPool.BadSigma.selector);
        h.verifyDeposit{gas: CAP}(x.d, x.stmt, x.p, x.b, x.s);
    }

    function _refAud(Aud memory x) internal {
        vm.expectRevert(IZetherPool.BadAuditorLink.selector);
        h.verifyAudit{gas: CAP}(x.d, x.stmt, x.yA, x.keyEpoch, x.b, x.l);
    }

    function _refCred(Cred memory x) internal {
        vm.expectRevert(IZetherPool.BadCreditSigma.selector);
        h.verifyCredit{gas: CAP}(x.d, x.stmt, x.w, x.b, x.c, x.s);
    }

    function _refPk(Pk memory x) internal {
        vm.expectRevert(IZetherPool.BadOpeningPok.selector);
        h.verifyPok{gas: CAP}(x.d, x.stmt, x.role, x.proofHash, x.b, x.cCp, x.pok);
    }

    /// The refusal `err`, and for the identity under `ID_BOUND` gas: before the transcript and any precompile.
    function _cheap(bytes memory call, bytes4 err) internal {
        uint256 g = gasleft();
        (bool ok, bytes memory out) = address(h).staticcall{gas: CAP}(call);
        uint256 used = g - gasleft();
        assertFalse(ok, "accepted");
        assertEq(bytes4(out), err);
        assertLt(used, ID_BOUND, "the identity refused before the precompiles");
    }

    // ------------------------------------------------------------------ transcripts

    /// Every `st` of `transcripts.json`'s row `i` (`count` absorbs) by ZetherTranscript, then the library's state
    /// before `e` and `e`.
    function _transcript(uint256 i, uint256 count, string memory init, bytes32 libState) internal view {
        string memory k = string.concat(".sigma[", vm.toString(i), "]");
        assertEq(vm.parseJsonString(trans, string.concat(k, ".init")), init);
        assertTrue(vm.keyExistsJson(trans, string.concat(k, ".absorbs[", vm.toString(count - 1), "]")), "absorbs");
        assertFalse(vm.keyExistsJson(trans, string.concat(k, ".absorbs[", vm.toString(count), "]")), "absorbs");
        bytes32 st = keccak256(bytes(init));
        for (uint256 a; a < count; ++a) {
            string memory ka = string.concat(k, ".absorbs[", vm.toString(a), "]");
            st = ZetherTranscript.absorb(
                st,
                vm.parseJsonString(trans, string.concat(ka, ".label")),
                vm.parseJsonBytes(trans, string.concat(ka, ".data"))
            );
            assertEq(st, _b32(trans, string.concat(ka, ".st")), "st after an absorb");
        }
        assertEq(libState, st, "the library's state before e");
        (bytes32 st2, uint256 e) = ZetherTranscript.challenge(st, "e", R);
        assertEq(st2, _b32(trans, string.concat(k, ".stAfterChallenge")));
        assertEq(e, _u(trans, string.concat(k, ".e")), "e");
    }

    function test_depositTranscriptEqualsVector() public view {
        Dep memory x = _dep(".deposit");
        _transcript(0, 18, "SCAAS-ZETHER-POOL-SIGMA-V1", h.depositState(x.d, x.stmt, x.p, x.b, x.s));
    }

    function test_creditTranscriptEqualsVector() public view {
        Cred memory x = _cred(".withdraw");
        _transcript(2, 22, "SCAAS-ZETHER-POOL-CREDIT-V1", h.creditState(x.d, x.stmt, x.w, x.b, x.c, x.s));
    }

    function test_auditTranscriptEqualsVector() public view {
        Aud memory x = _aud(".withdraw");
        _transcript(4, 16, "SCAAS-ZETHER-POOL-AUDIT-V1", h.auditState(x.d, x.stmt, x.yA, x.keyEpoch, x.b, x.l));
    }

    function test_pokTranscriptEqualsVector() public view {
        for (uint256 i; i < 3; ++i) {
            Pk memory x = _pk(i);
            _transcript(
                1 + 2 * i,
                11,
                "SCAAS-ZETHER-POOL-OPENING-V1",
                h.pokState(x.d, x.stmt, x.role, x.proofHash, x.b, x.cCp, x.pok)
            );
        }
    }

    // ------------------------------------------------------------------ accepts

    function test_depositAccepts() public view {
        _vDep(_dep(".deposit"));
    }

    function test_auditAccepts() public view {
        _vAud(_aud(".withdraw"));
    }

    function test_creditAccepts() public view {
        _vCred(_cred(".withdraw"));
        _vCred(_cred(".withdrawNoCopy"));
    }

    function test_pokAccepts() public view {
        for (uint256 i; i < 3; ++i) {
            _vPk(_pk(i));
        }
    }

    // ------------------------------------------------------------------ one negative per equation

    function _row(string memory grp, string memory name) internal view returns (string memory) {
        for (uint256 i; i < 8; ++i) {
            string memory k = string.concat(".", grp, "[", vm.toString(i), "]");
            if (keccak256(bytes(vm.parseJsonString(sigma, string.concat(k, ".name")))) == keccak256(bytes(name))) {
                return k;
            }
        }
        revert(string.concat("no row ", name));
    }

    function test_depositRefusesEachEquation() public {
        _refDep(_dep(_row("negatives", "deposit_wrong_v"))); // 1: C_out
        _refDep(_dep(_row("valueMismatch", "cp_value_mismatch_deposit"))); // 2: cCp
    }

    function test_creditRefusesEachEquation() public {
        _refCred(_cred(_row("negatives", "credit_wrong_w"))); // 1: cW
        _refCred(_cred(_row("negatives", "credit_wrong_s"))); // 2: dW
        _refCred(_cred(_row("negatives", "credit_copy_wrong_w"))); // 3: cWa
        _refCred(_cred(_row("negatives", "credit_copy_wrong_t"))); // 4: dWa
        _refCred(_cred(_row("valueMismatch", "cp_value_mismatch_credit"))); // 5: cCpW
    }

    function test_auditRefusesEachEquation() public {
        _refAud(_aud(_row("negatives", "audit_wrong_label"))); // 1: cA
        _refAud(_aud(_row("negatives", "audit_wrong_t"))); // 2: dA
        _refAud(_aud(_row("valueMismatch", "cp_value_mismatch_auditor"))); // 3: cCp
    }

    /// The PoK's one equation: `pok.json`'s garbage PoK (not a point) and another `cCp`.
    function test_pokRefusesEachEquation() public {
        Pk memory x = _pk(0);
        x.pok = _pokBytes(vm.parseJsonBytes(pokj, ".garbage.bytes"));
        _refPk(x);
        x = _pk(0);
        x.cCp = _p(pokj, ".negatives[0].cCp");
        _refPk(x);
    }

    // ------------------------------------------------------------------ condition 4's value mismatch

    function test_depositRefusesValueMismatch() public {
        _refDep(_dep(_row("valueMismatch", "cp_value_mismatch_deposit")));
    }

    function test_creditRefusesValueMismatch() public {
        _refCred(_cred(_row("valueMismatch", "cp_value_mismatch_credit")));
    }

    function test_auditRefusesValueMismatch() public {
        _refAud(_aud(_row("valueMismatch", "cp_value_mismatch_auditor")));
    }

    // ------------------------------------------------------------------ scalars >= r

    function test_depositRefusesScalarAboveR() public {
        for (uint256 i; i < 4; ++i) {
            Dep memory x = _dep(".deposit");
            if (i == 0) x.s.zV += R;
            if (i == 1) x.s.zS += R;
            if (i == 2) x.s.zR0 += R;
            if (i == 3) x.s.zR1 += R;
            _refDep(x);
        }
    }

    function test_auditRefusesScalarAboveR() public {
        for (uint256 i; i < 4; ++i) {
            Aud memory x = _aud(".withdraw");
            if (i == 0) x.l.zL += R;
            if (i == 1) x.l.zT += R;
            if (i == 2) x.l.zR0 += R;
            if (i == 3) x.l.zR1 += R;
            _refAud(x);
        }
    }

    function test_creditRefusesScalarAboveR() public {
        for (uint256 i; i < 5; ++i) {
            Cred memory x = _cred(".withdraw");
            if (i == 0) x.s.zW += R;
            if (i == 1) x.s.zS += R;
            if (i == 2) x.s.zT += R;
            if (i == 3) x.s.zR0 += R;
            if (i == 4) x.s.zR1 += R;
            _refCred(x);
        }
    }

    /// `pok.json`'s `zV + r` row, then each scalar `+ r`.
    function test_pokRefusesScalarAboveR() public {
        Pk memory x = _pk(0);
        x.pok = _pokBytes(vm.parseJsonBytes(pokj, ".scalarGeR.bytes"));
        assertEq(x.pok.zV, _pk(0).pok.zV + R, "the row is zV + r");
        _refPk(x);
        for (uint256 i; i < 3; ++i) {
            x = _pk(0);
            if (i == 0) x.pok.zV += R;
            if (i == 1) x.pok.zR0 += R;
            if (i == 2) x.pok.zR1 += R;
            _refPk(x);
        }
    }

    // ------------------------------------------------------------------ point fixtures (ZAP-0036)

    function _setDep(Dep memory x, uint256 at, IZetherToken.G1 memory p) internal pure {
        if (at == 0) x.s.cCp = p;
        if (at == 1) x.s.a1 = p;
        if (at == 2) x.s.a2 = p;
    }

    function test_depositRefusesPointFixtures() public {
        string[3] memory bad = ["offCurve", "offSubgroup", "coordGeP"];
        for (uint256 at; at < 3; ++at) {
            for (uint256 f; f < 3; ++f) {
                Dep memory x = _dep(".deposit");
                _setDep(x, at, _fix(bad[f]));
                _refDep(x);
            }
            Dep memory y = _dep(".deposit");
            _setDep(y, at, _fix("identity"));
            _cheap(abi.encodeCall(h.verifyDeposit, (y.d, y.stmt, y.p, y.b, y.s)), IZetherPool.BadSigma.selector);
        }
    }

    function _setAud(Aud memory x, uint256 at, IZetherToken.G1 memory p) internal pure {
        if (at == 0) x.l.cA = p;
        if (at == 1) x.l.dA = p;
        if (at == 2) x.l.cCp = p;
        if (at == 3) x.l.a1 = p;
        if (at == 4) x.l.a2 = p;
        if (at == 5) x.l.a3 = p;
    }

    function test_auditRefusesPointFixtures() public {
        string[3] memory bad = ["offCurve", "offSubgroup", "coordGeP"];
        for (uint256 at; at < 6; ++at) {
            for (uint256 f; f < 3; ++f) {
                Aud memory x = _aud(".withdraw");
                _setAud(x, at, _fix(bad[f]));
                _refAud(x);
            }
            Aud memory y = _aud(".withdraw");
            _setAud(y, at, _fix("identity"));
            _cheap(
                abi.encodeCall(h.verifyAudit, (y.d, y.stmt, y.yA, y.keyEpoch, y.b, y.l)),
                IZetherPool.BadAuditorLink.selector
            );
        }
    }

    function _setCred(Cred memory x, uint256 at, IZetherToken.G1 memory p) internal pure {
        if (at == 0) x.c.cW = p;
        if (at == 1) x.c.dW = p;
        if (at == 2) x.c.cWa = p;
        if (at == 3) x.c.dWa = p;
        if (at == 4) x.c.cCpW = p;
        if (at == 5) x.s.a1 = p;
        if (at == 6) x.s.a2 = p;
        if (at == 7) x.s.a3 = p;
        if (at == 8) x.s.a4 = p;
        if (at == 9) x.s.a5 = p;
    }

    /// On the row with the auditor copy, every point; the identity of each refused before the precompiles.
    function test_creditRefusesPointFixtures() public {
        string[3] memory bad = ["offCurve", "offSubgroup", "coordGeP"];
        for (uint256 at; at < 10; ++at) {
            for (uint256 f; f < 3; ++f) {
                Cred memory x = _cred(".withdraw");
                _setCred(x, at, _fix(bad[f]));
                _refCred(x);
            }
            Cred memory y = _cred(".withdraw");
            _setCred(y, at, _fix("identity"));
            _cheap(
                abi.encodeCall(h.verifyCredit, (y.d, y.stmt, y.w, y.b, y.c, y.s)), IZetherPool.BadCreditSigma.selector
            );
        }
    }

    function test_pokRefusesPointFixtures() public {
        string[3] memory bad = ["offCurve", "offSubgroup", "coordGeP"];
        for (uint256 at; at < 2; ++at) {
            for (uint256 f; f < 3; ++f) {
                Pk memory x = _pk(1);
                if (at == 0) x.cCp = _fix(bad[f]);
                else x.pok.a = _fix(bad[f]);
                _refPk(x);
            }
            Pk memory y = _pk(1);
            if (at == 0) y.cCp = _fix("identity");
            else y.pok.a = _fix("identity");
            _cheap(
                abi.encodeCall(h.verifyPok, (y.d, y.stmt, y.role, y.proofHash, y.b, y.cCp, y.pok)),
                IZetherPool.BadOpeningPok.selector
            );
        }
    }

    // ------------------------------------------------------------------ named rules

    /// ZAP-0065: without the auditor copy `cWa = dWa = a3 = a4 = O` and `zT = 0` (the row of circuit 8; `Y_a` absorbed
    /// as `O` whatever key the caller passes); any of them otherwise, or a half copy, refused.
    function test_creditAllowsIdentityOnlyWhereNamed() public {
        Cred memory x = _cred(".withdrawNoCopy");
        assertEq(keccak256(abi.encode(x.c.cWa, x.c.dWa, x.s.a3, x.s.a4)), keccak256(new bytes(512)), "no copy");
        assertEq(x.s.zT, 0);
        _vCred(x);
        x.w.yA = _fix("valid");
        _vCred(x);
        x = _cred(".withdrawNoCopy");
        x.s.zT = 1;
        _refCred(x);
        x = _cred(".withdrawNoCopy");
        x.s.a3 = _fix("valid");
        _refCred(x);
        x = _cred(".withdrawNoCopy");
        x.s.a4 = _fix("valid");
        _refCred(x);
        // a half copy: `dWa` without `cWa`
        x = _cred(".withdraw");
        x.c.cWa = _fix("identity");
        _refCred(x);
    }

    /// Another role byte, another proof's bytes, another entry's digest, another `cCp`: `pok.json`'s negatives.
    function test_pokBindsRoleAndProof() public {
        for (uint256 i; i < 4; ++i) {
            string memory k = string.concat(".negatives[", vm.toString(i), "]");
            Pk memory x = _pk(0);
            x.role = uint8(_u(pokj, string.concat(k, ".role")));
            x.proofHash = _b32(pokj, string.concat(k, ".proofHash"));
            x.stmt = _b32(pokj, string.concat(k, ".digest"));
            x.cCp = _p(pokj, string.concat(k, ".cCp"));
            _refPk(x);
        }
        Pk memory y = _pk(1);
        y.role = 3;
        _refPk(y);
    }

    function test_zeroChallengeRefused() public {
        assertEq(h.nonZero(1, IZetherPool.BadSigma.selector), 1);
        bytes4[4] memory errs = [
            IZetherPool.BadSigma.selector,
            IZetherPool.BadAuditorLink.selector,
            IZetherPool.BadCreditSigma.selector,
            IZetherPool.BadOpeningPok.selector
        ];
        for (uint256 i; i < 4; ++i) {
            vm.expectRevert(errs[i]);
            h.nonZero(0, errs[i]);
        }
    }
}
