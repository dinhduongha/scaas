// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {Test, Vm, console2} from "forge-std/Test.sol";
import {PoseidonBls} from "./PoseidonBls.sol";
import {PlonkVerifierBls} from "./PlonkVerifierBls.sol";
import {ZetherPoolSpike} from "./ZetherPoolSpike.sol";

/// Poseidon compressions, for their own gas figures. `payable`, not `pure`: a static call is not its own transaction
/// under `isolate = true` (A-3), so it would report frame gas without intrinsic or calldata gas.
contract PoseidonHarness {
    function hash2(uint256 tag, uint256 x, uint256 y) external payable returns (uint256) {
        return PoseidonBls.hash2(tag, x, y);
    }

    /// `n` chained compressions: `n = 32` minus `n = 0` is the hashing part of an insert.
    function chain(uint256 n) external payable returns (uint256 x) {
        for (uint256 i; i < n; ++i) {
            x = PoseidonBls.hash2(5, x, i);
        }
    }
}

/// The verifier alone, for its own gas figure (`payable`, not `view`: its own transaction, as above).
contract VerifierHarness {
    function verify(uint256[6] calldata pi, bytes calldata proof) external payable returns (bool) {
        return PlonkVerifierBls.verify(pi, proof);
    }
}

/// RESEARCH ONLY (Zether anonymity spike, plan docs/superpowers/plans/2026-11-30-zether-anonymity-spike.md, Z2c): the
/// withdraw of grade Z-c against the proofs of `clients/zether-prover/research/anonymity` (`fixtures.json`, an INSECURE
/// test SRS). The positive control first; each negative changes one thing. Gas is logged, not pinned (`isolate = true`:
/// `vm.lastCallGas` is a state-changing call's own transaction, regular gas and EIP-8037 state gas apart).
contract ZetherPoolSpikeTest is Test {
    uint256 internal constant R = PoseidonBls.R;
    string internal fx;
    ZetherPoolSpike internal pool;

    struct W {
        uint256 root;
        uint256 nf;
        uint256 changeLeaf;
        address recipient;
        uint64 w;
        address relayer;
        uint64 fee;
        bytes proof;
    }

    function setUp() public {
        fx = vm.readFile("test/research/zether-anonymity/fixtures.json");
        pool = new ZetherPoolSpike();
        uint256[] memory leaves = vm.parseJsonUintArray(fx, ".leaves");
        for (uint256 i; i < leaves.length; ++i) {
            pool.deposit(leaves[i]);
        }
    }

    function _w(string memory k) internal view returns (W memory x) {
        x.root = vm.parseJsonUint(fx, string.concat(".", k, ".root"));
        x.nf = vm.parseJsonUint(fx, string.concat(".", k, ".nullifier"));
        x.changeLeaf = vm.parseJsonUint(fx, string.concat(".", k, ".changeLeaf"));
        x.recipient = vm.parseJsonAddress(fx, string.concat(".", k, ".recipient"));
        x.w = uint64(vm.parseJsonUint(fx, string.concat(".", k, ".w")));
        x.relayer = vm.parseJsonAddress(fx, string.concat(".", k, ".relayer"));
        x.fee = uint64(vm.parseJsonUint(fx, string.concat(".", k, ".fee")));
        x.proof = vm.parseJsonBytes(fx, string.concat(".", k, ".proof"));
    }

    function _withdraw(W memory x) internal {
        pool.withdraw(x.root, x.nf, x.changeLeaf, x.recipient, x.w, x.relayer, x.fee, x.proof);
    }

    function _expectBad(W memory x) internal {
        vm.expectRevert(ZetherPoolSpike.BadProof.selector);
        _withdraw(x);
    }

    // ------------------------------------------------------------------ Poseidon and the tree

    /// The reference KAT (poseidonperm_x5_255_3, input [0, 1, 2]): word 1 of the output is `hash2(0, 1, 2)`.
    function test_poseidonKat() public view {
        assertEq(PoseidonBls.hash2(0, 1, 2), vm.parseJsonUint(fx, ".poseidonKat[1]"));
    }

    /// The contract's frontier tree and the prover's tree agree on the root after the same five leaves.
    function test_rootMatchesProver() public view {
        assertEq(pool.nextIndex(), 5);
        assertEq(pool.roots(5), _w("positive").root);
    }

    // ------------------------------------------------------------------ positive control, then one change each

    function test_positiveControl() public {
        W memory x = _w("positive");
        _withdraw(x);
        assertTrue(pool.spent(x.nf));
        assertEq(pool.nextIndex(), 6);
        assertEq(pool.leaves(5), x.changeLeaf);
    }

    function test_rejectsAmountChanged() public {
        W memory x = _w("positive");
        x.w += 1;
        _expectBad(x);
    }

    function test_rejectsFeeChanged() public {
        W memory x = _w("positive");
        x.fee += 1;
        _expectBad(x);
    }

    function test_rejectsRecipientChanged() public {
        W memory x = _w("positive");
        x.recipient = address(0x33);
        _expectBad(x);
    }

    function test_rejectsRelayerChanged() public {
        W memory x = _w("positive");
        x.relayer = address(0x44);
        _expectBad(x);
    }

    function test_rejectsChangeLeafChanged() public {
        W memory x = _w("positive");
        x.changeLeaf += 1;
        _expectBad(x);
    }

    function test_rejectsReusedNullifier() public {
        W memory x = _w("positive");
        _withdraw(x);
        vm.expectRevert(ZetherPoolSpike.NullifierSpent.selector);
        _withdraw(x);
    }

    /// E-1: another proof of the same note (the full withdraw after the partial one): the nullifier is the note's,
    /// whatever the proof, amount or blinding.
    function test_rejectsSecondProofOfSpentNote() public {
        _withdraw(_w("positive"));
        W memory x = _w("full");
        assertEq(x.nf, _w("positive").nf);
        vm.expectRevert(ZetherPoolSpike.NullifierSpent.selector);
        _withdraw(x);
    }

    /// A root the pool never had (a proof on a wrong path proves another root; the circuit refuses the path itself,
    /// `tests/withdraw.rs::wrong_path_unsatisfiable`).
    function test_rejectsUnknownRoot() public {
        W memory x = _w("positive");
        x.root += 1;
        vm.expectRevert(ZetherPoolSpike.UnknownRoot.selector);
        _withdraw(x);
    }

    /// 29 later inserts keep the root among the last 30 (control); the 30th pushes it out.
    function test_acceptsRootAtWindowEdge() public {
        for (uint256 i; i < 29; ++i) {
            pool.deposit(1000 + i);
        }
        _withdraw(_w("positive"));
    }

    function test_rejectsStaleRoot() public {
        for (uint256 i; i < 30; ++i) {
            pool.deposit(1000 + i);
        }
        vm.expectRevert(ZetherPoolSpike.UnknownRoot.selector);
        _withdraw(_w("positive"));
    }

    /// F-1: a cheating prover's proof whose transcript absorbed the nullifier as `nf + r` (fixture `aliasNullifier`,
    /// `src/forged.rs`), sent with that value after the honest withdraw of the same note. Without the verifier's
    /// `< r` check on the public inputs it verifies (the challenges hash the raw bytes, PI(zeta) reduces) and
    /// `spent[nf + r]` is a fresh slot: a double spend. The check is a soundness guard.
    function test_rejectsNullifierAliasPlusR() public {
        W memory x = _w("positive");
        _withdraw(x);
        x.nf = vm.parseJsonUint(fx, ".aliasNullifier.nullifierPlusR");
        assertEq(x.nf, _w("positive").nf + R);
        x.proof = vm.parseJsonBytes(fx, ".aliasNullifier.proof");
        _expectBad(x);
    }

    /// `permNext + r` absorbed and sent by a cheating prover (fixture `aliasPermNext`): a second encoding of a valid
    /// proof, refused, not reduced (canonical form).
    function test_rejectsScalarNotBelowR() public {
        W memory x = _w("positive");
        x.proof = vm.parseJsonBytes(fx, ".aliasPermNext.proof");
        _expectBad(x);
    }

    /// A-7: the nullifier slot: another nullifier with a known root and an honest proof.
    function test_rejectsNullifierChanged() public {
        W memory x = _w("positive");
        x.nf += 1;
        _expectBad(x);
    }

    /// A-7: the root slot: a proof for root A sent under another known root B.
    function test_rejectsOtherKnownRoot() public {
        W memory x = _w("positive");
        x.root = pool.roots(4);
        assertTrue(pool.knownRoot(x.root) && x.root != _w("positive").root);
        _expectBad(x);
    }

    /// The opening proofs swapped: valid points, wrong proof.
    function test_rejectsSwappedOpenings() public {
        W memory x = _w("positive");
        bytes memory p = x.proof;
        for (uint256 i; i < 128; ++i) {
            (p[1408 + i], p[1536 + i]) = (p[1536 + i], p[1408 + i]);
        }
        _expectBad(x);
    }

    /// A point off the curve: the EIP-2537 G1MSM refuses it; the refusal is `BadProof` like every other (A-10).
    function test_rejectsPointOffCurve() public {
        W memory x = _w("positive");
        x.proof[127] = bytes1(uint8(x.proof[127]) ^ 1);
        _expectBad(x);
    }

    /// A-10: a chain without the precompile answers "success, empty": named apart from a refused proof, never read as
    /// zeros (with G1MSM's two results read as the identity the pairing check would pass).
    function test_missingPrecompileNamed() public {
        vm.mockCall(address(0x0c), bytes(""), bytes(""));
        W memory x = _w("positive");
        vm.expectRevert(PlonkVerifierBls.PrecompileMissing.selector);
        _withdraw(x);
    }

    /// A-13: the tree is full at 2^32 leaves: refused, not wrapped onto index 0.
    function test_rejectsInsertIntoFullTree() public {
        vm.store(address(pool), bytes32(uint256(95)), bytes32(uint256(1) << 32));
        assertEq(pool.nextIndex(), uint256(1) << 32);
        vm.expectRevert(ZetherPoolSpike.TreeFull.selector);
        pool.deposit(7);
    }

    /// A-7: a point on the curve outside the order-r subgroup (fixture `notInSubgroup`) as the first wire commitment:
    /// the EIP-2537 G1MSM refuses it.
    function test_rejectsPointNotInSubgroup() public {
        W memory x = _w("positive");
        bytes memory q = vm.parseJsonBytes(fx, ".notInSubgroup");
        for (uint256 i; i < 128; ++i) {
            x.proof[i] = q[i];
        }
        _expectBad(x);
    }

    /// A-2: a malformed proof costs a bounded amount: each precompile call forwards its own price with a margin, not
    /// all the gas left (a failing EIP-2537 call consumes what it was given). 30 M given, at most 2 M used.
    function test_malformedProofGasBounded() public {
        W memory x = _w("positive");
        x.proof[127] = bytes1(uint8(x.proof[127]) ^ 1);
        uint256 g = gasleft();
        vm.expectRevert(ZetherPoolSpike.BadProof.selector);
        pool.withdraw{gas: 30_000_000}(x.root, x.nf, x.changeLeaf, x.recipient, x.w, x.relayer, x.fee, x.proof);
        uint256 used = g - gasleft();
        console2.log("withdraw with an off-curve proof point, 30 M given: gas used", used);
        assertLt(used, 2_000_000);
    }

    function test_rejectsShortProof() public {
        W memory x = _w("positive");
        bytes memory p = x.proof;
        assembly ("memory-safe") {
            mstore(p, 1983)
        }
        _expectBad(x);
    }

    /// A full withdraw (change 0) still inserts its change leaf, so it looks like a partial one.
    function test_fullWithdrawInsertsZeroChange() public {
        W memory x = _w("full");
        assertEq(x.w + x.fee, 1000);
        _withdraw(x);
        assertEq(pool.leaves(5), x.changeLeaf);
        assertTrue(x.changeLeaf != 0);
    }

    // ------------------------------------------------------------------ gas (logged)

    function _log(string memory what) internal view {
        Vm.Gas memory g = vm.lastCallGas();
        console2.log(string.concat(what, " gas: regular / state"), g.gasTotalUsed, uint256(int256(g.gasStateUsed)));
    }

    function test_gas_verify() public {
        VerifierHarness h = new VerifierHarness();
        W memory x = _w("positive");
        uint256[6] memory pi = [x.root, x.nf, x.changeLeaf, x.w, x.fee, pool.ctxOf(x.recipient, x.w, x.relayer, x.fee)];
        assertTrue(h.verify(pi, x.proof));
        _log("verify (tx: intrinsic + calldata + verify)");
    }

    function test_gas_hash2() public {
        PoseidonHarness h = new PoseidonHarness();
        h.hash2(5, 1, 2);
        _log("hash2 (tx: intrinsic + calldata + one permutation)");
        h.chain(0);
        _log("chain(0) (tx: intrinsic + calldata + loop exit)");
        h.chain(32);
        _log("chain(32) (tx: 32 chained permutations)");
    }

    /// A-4: the first insert into a fresh pool creates every frontier slot.
    function test_gas_firstInsert() public {
        ZetherPoolSpike fresh = new ZetherPoolSpike();
        fresh.deposit(12345);
        _log("first insert into a fresh pool (index 0)");
    }

    function test_gas_insert() public {
        pool.deposit(12345);
        _log("insert at index 5 (deposit, leaf kept in state)");
    }

    function test_gas_withdraw() public {
        _withdraw(_w("positive"));
        _log("withdraw (root window, nullifier, ctx, verify, change insert; root slot new)");
    }

    /// After the root ring is full (31 roots), a root write reuses a slot: the steady-state state gas.
    function test_gas_steady() public {
        for (uint256 i; i < 25; ++i) {
            pool.deposit(1000 + i);
        }
        pool.deposit(12345);
        _log("insert, ring full (steady state)");
        _withdraw(_w("positive"));
        _log("withdraw, ring full (steady state)");
    }
}
