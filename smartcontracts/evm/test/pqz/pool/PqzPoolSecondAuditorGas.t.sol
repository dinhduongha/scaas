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
/// cold account, once; op 13 `APPEND`, its answer the digest `(W0, W1)` twice.
contract PoolPrices {
    uint256 internal immutable ROW;
    uint256 internal immutable APPEND;
    uint256 internal immutable W0;
    uint256 internal immutable W1;

    constructor(uint256 row, uint256 append, PqzPoolDigest memory d) {
        (ROW, APPEND, W0, W1) = (row, append, d.w0, d.w1);
    }

    fallback(bytes calldata d) external returns (bytes memory) {
        bool tree = uint8(d[0]) == 13;
        uint256 b = tree ? APPEND : ROW + 3 * ((d.length + 31) / 32) - 2_900;
        uint256 g0 = gasleft();
        while (g0 - gasleft() < b) {}
        return tree ? abi.encode(W0, W1, W0, W1) : abi.encode(uint256(1));
    }
}

/// @notice SAU-0080 row 30: the pool's payouts with C as full transactions, regular and state gas apart, at `n2304-kmax4096`, with a
///         reference, proofs of their op's greatest length there and ciphertexts and proofs as dense as real ones. Each figure is held
///         to its own limit, regular to 2^24 (EIP-7825) and the sum to 100 M (EIP-8037), or the row says it is over. The precompile
///         costs its row of the tree's own schedule (`chain/engine-pqz.json`) and the input's charge. UNAUDITED.
contract PqzPoolSecondAuditorGasTest is PqzPoolSecondAuditorTaxKit {
    uint256 internal constant TX = uint256(1) << 24;
    uint256 internal constant BLOCK = 100_000_000;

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

    /// `op` 0: an `OFFCHAIN` token, no call of the precompile.
    function _run(string memory name, bytes memory data, uint8 op, bytes32 id, uint256 stLen)
        internal
        returns (uint256 g, uint256 st)
    {
        uint256 snap = vm.snapshotState();
        uint256 row = op == 0 ? 2_900 : _schedulePrice(op, id, stLen);
        vm.clearMockedCalls();
        _kem(bob, 3, keccak256("kem0")); // the registry's records only
        _kem(carol, 4, keccak256("kem1"));
        string memory j = vm.readFile("../../pqz-core/nethermind/chain/engine-pqz.json");
        uint256 last;
        while (vm.keyExistsJson(j, string.concat(".schedules[", vm.toString(last + 1), "]"))) ++last;
        uint256 append = vm.parseJsonUint(j, string.concat(".schedules[", vm.toString(last), "].poolAppendMdsGas"));
        vm.etch(PQZ, address(new PoolPrices(row, append, _c(0xD))).code);
        (bool ok, bytes memory ret) = address(tok).call(data);
        if (!ok) {
            assembly ("memory-safe") { revert(add(ret, 32), mload(ret)) }
        }
        Vm.Gas memory used = vm.lastCallGas();
        (g, st) = (used.gasTotalUsed, uint256(int256(used.gasStateUsed)));
        vm.revertToState(snap);
        console2.log(string.concat("POOLAUD2GAS ", name, g > TX ? " | OVER 2^24" : " | under 2^24"), g, st);
        console2.log(
            string.concat("  ", g + st > 60_000_000 ? "OVER 60 M" : "fits 60 M", " | calldata, its floor"),
            data.length,
            15_000 + 64 * data.length
        );
        assertGt(data.length, 200_000, "a proof of its real length is in the call");
    }

    /// `(regular, state)` is the row's pin, and each limit is kept unless `over` says which it passes (1 regular, 2 the sum).
    function _pin(string memory name, uint256[2] memory got, uint256[2] memory want, uint8 over) internal pure {
        assertEq(got[0] > TX, over & 1 != 0, string.concat(name, ": regular against 2^24"));
        assertEq(got[0] + got[1] > BLOCK, over & 2 != 0, string.concat(name, ": regular + state against 100 M"));
        assertEq(abi.encode(got), abi.encode(want), string.concat(name, ": its pin"));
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

    /// The forms: 0 without the auditor's copy, 1 with it, 2 from epoch 1 on, 3 that in the `CREATOR` mode with a delivery.
    function _mergedRow(bool regulated, uint256 form, bool twin) internal returns (uint256[2] memory r) {
        (aMode, creator) = (form == 0 ? 0 : 2, form == 3);
        _mergedToken(regulated, keccak256(abi.encode("merged", regulated, form, twin)));
        if (form > 1) _epochOne();
        Merged memory m = _merged(1, PAY_ID);
        (m.x.o.u, m.x.o.vRecipient) = (_full(1, PqzCt.PK), _full(2, PqzCt.V));
        if (form != 0) m.x.o.vAuditor = _full(3, PqzCt.V);
        m.a.vSecondAuditor = _full(4, PqzCt.V);
        if (form == 3) m.w.delivery = PqzPoolDelivery(1, _dense(1_600), _dense(133), _dense(81));
        bytes memory st;
        bytes memory data;
        string memory name =
            string.concat(regulated ? "k12 " : "k4 ", twin ? "twin merged " : "merged ", vm.toString(form));
        if (twin) {
            st = _pool().poolWithdrawHiddenStatement(m.w, m.x.o);
            data = abi.encodeCall(
                IPqzPool.mtxPoolWithdrawHidden,
                (m.w, m.x.o, _dense(_greatest("max-proof-len", "WITHDRAW-HIDDEN")), noVerdict())
            );
            (r[0], r[1]) = _run(name, data, 10, _pool().poolPsid(), st.length);
            return r;
        }
        st = _second().poolWithdrawHiddenSecondAuditorStatement(m.w, m.x.o, m.a);
        data = abi.encodeCall(
            IPqzSecondAuditor.mtxPoolWithdrawHiddenSecondAuditor,
            (m.w, m.x.o, m.a, _dense(_greatest("stmts-aud2", "WITHDRAW-HIDDEN-AUD2")), noVerdict())
        );
        (r[0], r[1]) = _run(name, data, 21, _second().poolSecondAuditorPsid(), st.length);
    }

    function test_gas_merged() public {
        for (uint256 i; i < 8; ++i) {
            _mergedRow(i > 3, i % 4, false);
        }
        for (uint256 i; i < 4; ++i) {
            _mergedRow(false, i, true);
        }
    }

    // ------------------------------------------------------------------ the two steps

    function _stepARow(string memory name) internal returns (uint256[2] memory r) {
        PqzPoolWithdrawStepA memory w = _saC(9, FEEB);
        bytes memory st = _second().poolStepASecondAuditorStatement(w, _argsA(PAY_ID));
        bytes memory proof = _dense(_greatest("max-proof-len", "WITHDRAW-COMMIT"));
        IPqzToken.PqzSignedVerdict memory v = _verdictOver(st, _pool().poolPsid(), proof);

        (r[0], r[1]) = _run(
            name,
            abi.encodeCall(IPqzSecondAuditor.mtxPoolWithdrawStepASecondAuditor, (w, _argsA(PAY_ID), proof, v)),
            _off() ? 0 : 9,
            _pool().poolPsid(),
            st.length
        );
    }

    function _stepBRow(string memory name) internal returns (uint256[2] memory r) {
        StepB memory s = _stepBC(1);
        (s.x.o.u, s.x.o.vRecipient) = (_full(1, PqzCt.PK), _full(2, PqzCt.V));
        if (s.x.o.vAuditor.length != 0) s.x.o.vAuditor = _full(3, PqzCt.V);
        s.a.vSecondAuditor = _full(4, PqzCt.V);
        bytes memory st = _second().poolStepBSecondAuditorStatement(s.b, s.x.o, s.a);
        bytes memory proof = _dense(_greatest("stmts-aud2", "NOTE-OUT-AUD2"));
        IPqzToken.PqzSignedVerdict memory v = _verdictOver(st, _second().poolSecondAuditorPsid(), proof);
        (r[0], r[1]) = _run(
            name,
            abi.encodeCall(IPqzSecondAuditor.mtxPoolWithdrawStepBSecondAuditor, (s.b, s.x.o, s.a, proof, v)),
            _off() ? 0 : 20,
            _second().poolSecondAuditorPsid(),
            st.length
        );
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

    function test_gas_steps() public {
        _stepAC(1, FEEB, PAY_ID);
        _stepARow("k12 step A");
        _stepBRow("k12 step B, both");
        aMode = 0;
        _fresh("gas0");
        _stepAC(1, FEEB, PAY_ID);
        _stepBRow("k12 step B, C alone");
        (aMode, pLink) = (2, true);
        _fresh("gaslink");
        _stepARow("k12 step A with the link");
        pLink = false;
        _useOff(true, "gasopen");
        _stepAC(1, FEEB, PAY_ID);
        _stepARow("k12 opening step A");
        _stepBRow("k12 opening step B, both");
    }

    // ------------------------------------------------------------------ the taxed step B

    /// `env`: both envelopes, or on an opening token the sealed reference.
    function _taxedRow(string memory name, bool f, bool env) internal returns (uint256[2] memory r) {
        uint256 snap = vm.snapshotState();
        _stepAC(1, f ? 0 : FEEB, PAY_ID);
        PayC memory p = _payC(f, 1);
        if (env && _isOpen()) p.o.sealedRef = _dense(80);
        if (env && !_isOpen()) _envsC(p, true, true);
        bytes memory st = _taxC().poolPayWithTaxSecondAuditorStatement(p.b, p.o);
        string memory rel = !f ? "NOTE-OUT-TAX-AUD2" : p.shared ? "NOTE-OUT-TAX-FEE-AUD2" : "NOTE-OUT-TAX-FEE2-AUD2";
        bytes memory proof = _dense(_greatest("stmts-aud2", rel));
        IPqzToken.PqzSignedVerdict memory v = _verdictOver(st, _taxC().poolTaxSecondAuditorPsid(), proof);
        (r[0], r[1]) = _run(
            name,
            abi.encodeCall(IPqzSecondAuditorTax.mtxPoolPayWithTaxSecondAuditor, (p.b, p.o, proof, v)),
            _off() ? 0 : 22,
            _taxC().poolTaxSecondAuditorPsid(),
            st.length
        );
        vm.revertToState(snap);
    }

    function test_gas_taxed() public {
        for (uint256 t; t < 4; ++t) {
            aMode = t & 1 == 0 ? 2 : 0;
            if (t > 1) _useOff(true, bytes32(0x6A0 + t));
            else _fresh(bytes32(0x6A0 + t));
            for (uint256 k; k < 4; ++k) {
                string memory n = string.concat("k12 taxed S", t > 1 ? "1" : "0", "F", k & 1 != 0 ? "1" : "0");
                n = string.concat(n, "A", t & 1 == 0 ? "1" : "0", k > 1 ? " env" : "");
                _taxedRow(n, k & 1 != 0, k > 1);
            }
        }
    }
}
