// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {console2, Vm} from "forge-std/Test.sol";
import {PqzPoolSecondAuditorTaxKit} from "./PqzPoolSecondAuditorTax.t.sol";
import {noVerdict} from "../helpers/PqzVerdicts.sol";
import {IFactoryToken} from "../../../src/factory/IFactoryToken.sol";
import {IOpenFactory} from "../../../src/factory/IOpenFactory.sol";
import {IPqzSecondAuditor, IPqzSecondAuditorTax} from "../../../src/pqz/IPqzSecondAuditor.sol";
import {IPqzToken} from "../../../src/pqz/IPqzToken.sol";
import {NormalPqzToken} from "../../../src/pqz/NormalPqzToken.sol";
import {PqzCt} from "../../../src/pqz/PqzCt.sol";
import {PqzSet} from "../../../src/pqz/PqzSet.sol";
import {IPqzPool} from "../../../src/pqz/pool/IPqzPool.sol";
import {PqzPoolDelivery, PqzPoolDigest, PqzPoolWithdrawStepA} from "../../../src/pqz/pool/PqzPoolTypes.sol";

/// The precompile at the chain's prices for a pool transaction: a proof op `ROW + 3 · ⌈len / 32⌉` (CTR-PQZ-0011), less 2,900 for this
/// cold account, once; op 13 `APPEND`, its answer the digest `(W0, W1)` twice. A proof op answers 1 to the input `INPUT` hashes alone:
/// at these lengths every byte the entry sends is the one the statement's view and the proof give.
contract PoolPrices {
    uint256 internal immutable ROW;
    uint256 internal immutable APPEND;
    uint256 internal immutable W0;
    uint256 internal immutable W1;
    bytes32 internal immutable INPUT;

    constructor(uint256 row, uint256 append, PqzPoolDigest memory d, bytes32 input) {
        (ROW, APPEND, W0, W1, INPUT) = (row, append, d.w0, d.w1, input);
    }

    fallback(bytes calldata d) external returns (bytes memory) {
        bool tree = uint8(d[0]) == 13;
        uint256 b = tree ? APPEND : ROW + 3 * ((d.length + 31) / 32) - 2_900;
        uint256 g0 = gasleft();
        bool known = tree || keccak256(d) == INPUT; // within the row's own price
        while (g0 - gasleft() < b) {}
        return tree ? abi.encode(W0, W1, W0, W1) : abi.encode(uint256(known ? 1 : 0));
    }
}

/// @notice SAU-0080 row 30: the pool's payouts with C as full transactions, regular and state gas apart, at `n2304-kmax4096`, with a
///         reference, proofs of their op's greatest length there and ciphertexts and proofs as dense as real ones. Each figure is held
///         to its own limit, regular to 2^24 (EIP-7825) and the sum to 100 M (EIP-8037), or the row says it is over. The precompile
///         costs its row of the tree's own schedule (`chain/engine-pqz.json`) and the input's charge. UNAUDITED.
contract PqzPoolSecondAuditorGasTest is PqzPoolSecondAuditorTaxKit {
    uint256 internal constant TX = uint256(1) << 24;
    uint256 internal constant BLOCK = 100_000_000;
    uint256 internal constant PROBE = 10_000_000;
    /// The room under 2^24 the owner accepted for the merged payout with both auditors, "about 290 thousand" (2026-12-31): the owner's
    /// figure, not a measurement. The dearest row had 294,406 when this check was set, on the tree that joins the pool's entries with the
    /// taxed payment's. The exact gas is held by the rows' pins; below this floor the form goes back to the owner.
    uint256 internal constant MERGED_ROOM = 290_000;
    /// Every row's `[regular, state]`.
    string internal constant PINS = "test/vectors/pqz-pool-second-auditor-gas.json";

    function _isWrapped() internal pure override returns (bool) {
        return false;
    }

    function setUp() public override {
        super.setUp();
        if (keccak256(bytes(PqzSet.NAME)) != keccak256("n2304-kmax4096")) vm.skip(true, "measured at the default set");
    }

    /// `n` bytes as dense as a proof's: about one in 256 zero.
    function _dense(uint256 n) internal pure returns (bytes memory p) {
        p = new bytes(n);
        for (uint256 i; i < n; i += 32) {
            bytes32 w = keccak256(abi.encode("proof", i));
            assembly ("memory-safe") { mstore(add(add(p, 32), i), w) }
        }
    }

    /// `n` bytes of coefficients over all of `[0, q)`, packed.
    function _full(uint256 seed, uint256 n) internal pure returns (bytes memory) {
        bytes memory b = new bytes(n);
        for (uint256 i; i < n; i += 32) {
            uint256 h = uint256(keccak256(abi.encode(seed, i)));
            uint256 w;
            for (uint256 k; k < 4; ++k) {
                w = w << 64 | uint64(h >> 64 * k) % PqzSet.Q;
            }
            assembly ("memory-safe") { mstore(add(add(b, 32), i), w) }
        }
        return _packed(b);
    }

    /// THE PROOF LENGTH EVERY ROW USES: `rel`'s greatest at this set (`maxProofLen` of the committed vectors), never an empty or a short
    /// stand-in, so the calldata floor stands against the execution as on a chain; the bytes are `_dense`.
    function _greatest(string memory file, string memory rel) internal view returns (uint256 n) {
        string memory j =
            vm.readFile(string.concat(vm.projectRoot(), "/../vectors/pqz-pool/", PqzSet.NAME, "/", file, ".json"));
        for (uint256 i; vm.keyExistsJson(j, string.concat(".rows[", vm.toString(i), "]")); ++i) {
            string memory r = string.concat(".rows[", vm.toString(i), "]");
            if (keccak256(bytes(vm.parseJsonString(j, string.concat(r, ".relation")))) != keccak256(bytes(rel))) {
                continue;
            }
            // every token measured here has the Cauchy matrix; the other one's proofs are of another length
            if (keccak256(bytes(vm.parseJsonString(j, string.concat(r, ".matrix")))) != keccak256("mds")) continue;
            uint256 l = vm.parseJsonUint(j, string.concat(r, ".maxProofLen"));
            if (l > n) n = l;
        }
        assertGt(n, 0, rel);
    }

    /// One measured call. `op` 0: an `OFFCHAIN` token, no call of the precompile.
    struct Row {
        string name;
        uint8 op;
        bytes32 id;
        bytes st;
        bytes32 input; // the hash of what the proof op is asked
        bytes data;
    }

    function _input(Row memory c, bytes memory proof) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked(c.op, uint32(c.st.length), c.st, proof));
    }

    function _append() internal view returns (uint256) {
        string memory j = vm.readFile("../../pqz-core/nethermind/chain/engine-pqz.json");
        uint256 last;
        while (vm.keyExistsJson(j, string.concat(".schedules[", vm.toString(last + 1), "]"))) ++last;
        return vm.parseJsonUint(j, string.concat(".schedules[", vm.toString(last), "].poolAppendMdsGas"));
    }

    /// The precompile at the chain's prices, `extra` above the proof's row. No mock of the fixture is left, and nothing brings one back
    /// (`revertToState` does not), so a test builds every call before its first `_run`.
    function _prices(Row memory c, uint256 extra) internal {
        uint256 row = c.op == 0 ? 2_900 : _schedulePrice(c.op, c.id, c.st.length);
        vm.clearMockedCalls();
        _kem(bob, 3, keccak256("kem0")); // the registry's records only
        _kem(carol, 4, keccak256("kem1"));
        vm.etch(PQZ, address(new PoolPrices(row + extra, _append(), _c(0xD), c.input)).code);
    }

    function _measure(Row memory c, uint256 extra) internal returns (uint256[2] memory r) {
        uint256 snap = vm.snapshotState();
        _prices(c, extra);
        (bool ok, bytes memory ret) = address(tok).call(c.data);
        if (!ok) {
            assembly ("memory-safe") { revert(add(ret, 32), mload(ret)) }
        }
        Vm.Gas memory used = vm.lastCallGas();
        r = [uint256(used.gasTotalUsed), uint256(int256(used.gasStateUsed))];
        vm.revertToState(snap);
    }

    function _run(Row memory c, uint8 over) internal returns (uint256[2] memory r) {
        r = _measure(c, 0);
        _log(c.name, r, c.data.length);
        _pin(c.name, r, over);
        assertGt(c.data.length, 200_000, "a proof of its real length is in the call");
        if (r[0] != 15_000 + 64 * c.data.length || c.op == 0) return r;
        // on its floor: the execution, by a proof dearer by `PROBE`, which lifts the transaction off it
        uint256 exec = _measure(c, PROBE)[0] - PROBE;
        console2.log(string.concat("POOLAUD2GAS ", c.name, " | on its floor, its execution"), exec);
        assertLe(exec, r[0], string.concat(c.name, ": the execution is above the floor"));
    }

    /// The regular gas and its room to 2^24 (below 0: over), the state gas, the calldata and its floor (EIP-7976).
    function _log(string memory name, uint256[2] memory r, uint256 len) internal pure {
        string memory a = string.concat("POOLAUD2GAS ", name, " | regular ", vm.toString(r[0]));
        a = string.concat(a, " room ", vm.toString(int256(TX) - int256(r[0])), " | state ", vm.toString(r[1]));
        a = string.concat(a, " | calldata ", vm.toString(len), " floor ", vm.toString(15_000 + 64 * len));
        console2.log(a);
    }

    /// `(regular, state)` is the row's pin, and each limit is kept unless `over` says which it passes (1 regular, 2 the sum).
    function _pin(string memory name, uint256[2] memory got, uint8 over) internal view {
        assertEq(got[0] > TX, over & 1 != 0, string.concat(name, ": regular against 2^24"));
        assertEq(got[0] + got[1] > BLOCK, over & 2 != 0, string.concat(name, ": regular + state against 100 M"));
        uint256[] memory want = vm.parseJsonUintArray(vm.readFile(PINS), string.concat("['", name, "']"));
        assertEq(want.length, 2, name);
        assertEq(got[0], want[0], string.concat(name, ": regular, its pin"));
        assertEq(got[1], want[1], string.concat(name, ": state, its pin"));
    }

    // ------------------------------------------------------------------ the merged payout

    /// A merged-form token of kind 12, or 4: the same settings without the regulated layer.
    function _mergedToken(bool regulated, bytes32 id) internal {
        if (regulated) return _useMerged(id);
        IFactoryToken.TokenConfig memory c = _cfg(uint256(1) << 40);
        (c.conf.pqzPool.mode, c.conf.pqzPool.maxFee) = (1, 100);
        if (creator) c.conf.pqzPool.ragequitMode = 1;
        tok = NormalPqzToken(factory.createToken(IOpenFactory.TokenKind.NORMAL_PQZ, 1, abi.encode(c), id));
        assertEq(_pool().poolWithdrawForm(), 1, "the merged form");
        _fund(tok, alice, FUND);
    }

    /// From epoch 1 on an audited payout writes the epoch beside its entry; the auditor stays, so the statement does.
    function _epochOne() internal {
        uint256 w0 = uint256(vm.load(address(tok), PQZ_SLOT));
        vm.store(address(tok), PQZ_SLOT, bytes32(w0 | (1 << 208)));
        (uint32 epoch,,,,) = tok.auditorState();
        assertEq(epoch, 1);
    }

    /// The forms: 0 without the auditor's copy, 1 with it, 2 from epoch 1 on, 3 that in the `CREATOR` mode with a delivery. `direct`: no
    /// relayer named and no fee; else this caller is the payout's relayer and its fee is credited.
    function _mergedArgs(uint256 form, bool direct) internal view returns (Merged memory m) {
        m = _merged(1, PAY_ID);
        if (direct) (m.w.fee, m.w.feeRecipient) = (0, bytes32(0));
        else m.w.relayer = address(this);
        (m.x.o.u, m.x.o.vRecipient) = (_full(1, PqzCt.PK), _full(2, PqzCt.V));
        if (form != 0) m.x.o.vAuditor = _full(3, PqzCt.V);
        m.a.vSecondAuditor = _full(4, PqzCt.V);
        if (form == 3) m.w.delivery = PqzPoolDelivery(1, _dense(1_600), _dense(133), _dense(81));
    }

    function _twinRow(Merged memory m) internal view returns (Row memory c) {
        (c.op, c.id) = (10, _pool().poolPsid());
        c.st = _pool().poolWithdrawHiddenStatement(m.w, m.x.o);
        bytes memory proof = _dense(_greatest("max-proof-len", "WITHDRAW-HIDDEN"));
        c.input = _input(c, proof);
        c.data = abi.encodeCall(IPqzPool.mtxPoolWithdrawHidden, (m.w, m.x.o, proof, noVerdict()));
    }

    function _aud2Row(Merged memory m) internal view returns (Row memory c) {
        (c.op, c.id) = (21, _second().poolSecondAuditorPsid());
        c.st = _second().poolWithdrawHiddenSecondAuditorStatement(m.w, m.x.o, m.a);
        bytes memory proof = _dense(_greatest("stmts-aud2", "WITHDRAW-HIDDEN-AUD2"));
        c.input = _input(c, proof);
        c.data =
            abi.encodeCall(IPqzSecondAuditor.mtxPoolWithdrawHiddenSecondAuditor, (m.w, m.x.o, m.a, proof, noVerdict()));
    }

    /// The payout with C and its twin without, each relayed and direct, on one token.
    function _mergedRows(bool regulated, uint256 form) internal {
        (aMode, creator) = (form == 0 ? 0 : 2, form == 3);
        _mergedToken(regulated, keccak256(abi.encode("merged", regulated, form)));
        if (form > 1) _epochOne();
        Row[4] memory c;
        for (uint256 i; i < 4; ++i) {
            Merged memory m = _mergedArgs(form, i & 1 != 0);
            c[i] = i > 1 ? _twinRow(m) : _aud2Row(m);
            string memory n = string.concat(regulated ? "k12" : "k4", i > 1 ? " twin merged " : " merged ");
            c[i].name = string.concat(n, vm.toString(form), i & 1 != 0 ? " direct" : " relayed");
        }
        for (uint256 i; i < 4; ++i) {
            assertGe(
                int256(TX) - int256(_run(c[i], 0)[0]),
                int256(MERGED_ROOM),
                string.concat(c[i].name, ": the accepted room")
            );
        }
    }

    function test_gas_merged_k4_cAlone() public {
        _mergedRows(false, 0);
    }

    function test_gas_merged_k4_both() public {
        _mergedRows(false, 1);
    }

    function test_gas_merged_k4_epoch() public {
        _mergedRows(false, 2);
    }

    function test_gas_merged_k4_creator() public {
        _mergedRows(false, 3);
    }

    function test_gas_merged_k12_cAlone() public {
        _mergedRows(true, 0);
    }

    function test_gas_merged_k12_both() public {
        _mergedRows(true, 1);
    }

    function test_gas_merged_k12_epoch() public {
        _mergedRows(true, 2);
    }

    function test_gas_merged_k12_creator() public {
        _mergedRows(true, 3);
    }

    // ------------------------------------------------------------------ the two steps

    function _stepARow(string memory name) internal view returns (Row memory c) {
        PqzPoolWithdrawStepA memory w = _saC(9, FEEB);
        (c.name, c.op, c.id) = (name, _off() ? 0 : 9, _pool().poolPsid());
        c.st = _second().poolStepASecondAuditorStatement(w, _argsA(PAY_ID));
        bytes memory proof = _dense(_greatest("max-proof-len", "WITHDRAW-COMMIT"));
        c.input = _input(c, proof);
        IPqzToken.PqzSignedVerdict memory v = _verdictOver(c.st, c.id, proof);
        c.data = abi.encodeCall(IPqzSecondAuditor.mtxPoolWithdrawStepASecondAuditor, (w, _argsA(PAY_ID), proof, v));
    }

    function _stepBRow(string memory name) internal view returns (Row memory c) {
        StepB memory s = _stepBC(1);
        (s.x.o.u, s.x.o.vRecipient) = (_full(1, PqzCt.PK), _full(2, PqzCt.V));
        if (s.x.o.vAuditor.length != 0) s.x.o.vAuditor = _full(3, PqzCt.V);
        s.a.vSecondAuditor = _full(4, PqzCt.V);
        (c.name, c.op, c.id) = (name, _off() ? 0 : 20, _second().poolSecondAuditorPsid());
        c.st = _second().poolStepBSecondAuditorStatement(s.b, s.x.o, s.a);
        bytes memory proof = _dense(_greatest("stmts-aud2", "NOTE-OUT-AUD2"));
        c.input = _input(c, proof);
        IPqzToken.PqzSignedVerdict memory v = _verdictOver(c.st, c.id, proof);
        c.data = abi.encodeCall(IPqzSecondAuditor.mtxPoolWithdrawStepBSecondAuditor, (s.b, s.x.o, s.a, proof, v));
    }

    function _off() internal view returns (bool) {
        return tok.pqzVerifyConfig().pqzVerifyMode != 0;
    }

    function _verdictOver(bytes memory st, bytes32 id, bytes memory proof)
        internal
        view
        returns (IPqzToken.PqzSignedVerdict memory)
    {
        if (!_off()) return noVerdict();
        IPqzToken.PqzVerdict memory y = _verdict(tok, st, proof);
        y.proofSystemId = id;
        return _sign(tok, VKEY, y);
    }

    /// Both steps on the token in force; step B's obligation is made first.
    function _stepRows(string memory name) internal {
        _stepAC(1, FEEB, PAY_ID);
        if (pLink) _landLink(1);
        Row memory a = _stepARow(string.concat("k12 step A, ", name));
        Row memory b = _stepBRow(string.concat("k12 step B, ", name));
        _run(a, 0);
        _run(b, 0);
    }

    function test_gas_steps_both() public {
        _stepRows("both");
    }

    function test_gas_steps_cAlone() public {
        aMode = 0;
        _fresh("gas0");
        _stepRows("C alone");
    }

    function test_gas_steps_link() public {
        pLink = true;
        _fresh("gaslink");
        _stepRows("both, link");
    }

    function test_gas_steps_opening() public {
        _useOff(true, "gasopen");
        _stepRows("both, opening");
    }

    // ------------------------------------------------------------------ the taxed step B

    /// `env`: both envelopes, or on an opening token the sealed reference.
    function _taxedCall(string memory name, bool f, bool env) internal returns (Row memory c) {
        PayC memory p = _payC(f, f ? 2 : 1);
        if (env && _isOpen()) p.o.sealedRef = _dense(80);
        if (env && !_isOpen()) _envsC(p, true, true);
        (c.name, c.op, c.id) = (name, _off() ? 0 : 22, _taxC().poolTaxSecondAuditorPsid());
        c.st = _taxC().poolPayWithTaxSecondAuditorStatement(p.b, p.o);
        string memory rel = !f ? "NOTE-OUT-TAX-AUD2" : p.shared ? "NOTE-OUT-TAX-FEE-AUD2" : "NOTE-OUT-TAX-FEE2-AUD2";
        bytes memory proof = _dense(_greatest("stmts-aud2", rel));
        c.input = _input(c, proof);
        IPqzToken.PqzSignedVerdict memory v = _verdictOver(c.st, c.id, proof);
        c.data = abi.encodeCall(IPqzSecondAuditorTax.mtxPoolPayWithTaxSecondAuditor, (p.b, p.o, proof, v));
    }

    /// Without and with a hidden fee leg, each without and with its envelopes, on the token in force.
    function _taxedRows(string memory name) internal {
        _stepAC(1, FEEB, PAY_ID);
        _stepAC(2, 0, PAY_ID); // a hidden fee leg and `feeB` exclude each other
        Row[4] memory c;
        for (uint256 k; k < 4; ++k) {
            string memory n = string.concat("k12 taxed ", name, k & 1 != 0 ? ", fee leg" : "", k > 1 ? ", env" : "");
            c[k] = _taxedCall(n, k & 1 != 0, k > 1);
        }
        // the forms with a fee leg of its own are over 2^24 (ruled), all but the one without the auditor's copy
        uint8 feeLeg = aMode != 0 || _isOpen() ? 1 : 0;
        for (uint256 k; k < 4; ++k) {
            _run(c[k], k & 1 != 0 ? feeLeg : 0);
        }
    }

    function test_gas_taxed_both() public {
        _taxedRows("both");
    }

    function test_gas_taxed_cAlone() public {
        aMode = 0;
        _fresh("tax0");
        _taxedRows("C alone");
    }

    function test_gas_taxed_opening_both() public {
        _useOff(true, "taxopen2");
        _taxedRows("both, opening");
    }

    function test_gas_taxed_opening_cAlone() public {
        aMode = 0;
        _useOff(true, "taxopen0");
        _taxedRows("C alone, opening");
    }
}
