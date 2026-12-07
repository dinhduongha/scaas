// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

/// The callee of the probes: fresh storage writes (each a new slot, EIP-8037 state gas 64 x CPSB = 97,920), a clear, a view
/// that reports the gas it was given, a burner and an empty revert.
contract Gas8037Callee {
    /// `n` new slots from `base` (the caller's salt: never written before).
    function write(uint256 base, uint256 n) external {
        assembly ("memory-safe") {
            for { let i := 0 } lt(i, n) { i := add(i, 1) } { sstore(add(base, i), 1) }
        }
    }

    /// A hostile callee: new slots from `base` while more than 130,000 gas is left (one more slot fits even when its
    /// state gas comes from `gas_left`); returns how many it wrote.
    function drain(uint256 base) external returns (uint256 i) {
        assembly ("memory-safe") {
            for {} gt(gas(), 130000) { i := add(i, 1) } { sstore(add(base, i), 1) }
        }
    }

    function clear(uint256 slot) external {
        assembly ("memory-safe") { sstore(slot, 0) }
    }

    /// The gas this frame got, read first.
    function given() external view returns (uint256 g) {
        g = gasleft();
    }

    /// Out of gas: an endless loop (an exceptional halt, no return data).
    function burn() external pure {
        while (true) {}
    }

    /// An empty revert after `n` new slots (a revert, not a halt: its gas returns to the caller).
    function writeThenRevert(uint256 base, uint256 n) external {
        assembly ("memory-safe") {
            for { let i := 0 } lt(i, n) { i := add(i, 1) } { sstore(add(base, i), 1) }
            revert(0, 0)
        }
    }
}

/// The site patterns of `src/` (gas-8037 T1, ARCH-POS-0033 "Checked first") as one probe each, sent as real transactions at a
/// chosen `tx.gas` (below 2^24 + intrinsic: an empty EIP-8037 state-gas reservoir; above: a full one). Each emits what the
/// site's rule decides, so a run reads the verdict from the receipt's log. Test only.
contract Gas8037Probe {
    error Starved(uint256 left);

    /// what `GAS` returned at the frame's entry
    event Entry(uint256 gasLeft);
    /// the floor rule (`SigCheck._erc1271`, `UAStore.capped` / `voCall`, `UAKinds`, `PairingVerifiers._safe`,
    /// `RegulatedBase._regCall`, `OpenFactory._supports`, `ZetherLib._answers`): `left` at the check, the cap, what the cold
    /// callee got, and `ref` what a second cold callee of the same code got from a call with ample gas (the full cap)
    event Floor(uint256 left, uint256 cap, uint256 ref, uint256 got);
    /// the 63/64 inference (`PqzCore.requireHolder` / `verdictStatus`, `UAStore.verdict` / `via`): `ok`, inferred starved
    event Infer(uint256 mode, bool ok, bool starved);
    /// `TokenCall.ok`'s capped CALL into a writing callee: the cap, slots asked, the call's success
    event Capped(uint256 cap, uint256 n, bool ok);
    /// `TokenCall.ok` with a hostile callee: slots it wrote (each 97,920 state gas), the cap
    event Drained(uint256 cap, uint256 slots);
    /// `gasleft()` before and after a call whose callee clears a slot written earlier in the transaction
    event Rise(uint256 before, uint256 afterCall);

    Gas8037Callee public immutable callee;
    Gas8037Callee public immutable twin;

    constructor() {
        callee = new Gas8037Callee();
        twin = new Gas8037Callee();
    }

    /// `given()` of `c` by a `STATICCALL` with `cap`: the gas the callee got (0 on failure).
    function _given(address c, uint256 cap) private view returns (uint256 got) {
        assembly ("memory-safe") {
            mstore(0, 0x132c8641) // given()
            let s := staticcall(cap, c, 28, 4, 0, 32)
            got := mul(s, mload(0))
        }
    }

    function entry() external {
        emit Entry(gasleft());
    }

    /// The floor rule at its boundary: `k` new slots in this frame first (state gas from the reservoir, or from `gas_left`
    /// when it is empty), gas burnt until `gasleft()` sits just above `cap + cap / 63 + margin`, then the site's check and a
    /// `STATICCALL` with `cap` to the cold callee. Holds when `got` equals `ref` (the twin, cold too, called with ample gas
    /// first). `k` new slots are written by the twin, so `callee` stays cold.
    function floor(uint256 cap, uint256 margin, uint256 salt, uint256 k) external {
        uint256 ref = _given(address(twin), cap);
        if (k != 0) twin.write(salt, k);
        uint256 target = cap + cap / 63 + margin + 120;
        while (gasleft() > target) {}
        uint256 left = gasleft();
        if (left < cap + cap / 63 + margin) revert Starved(left);
        uint256 got = _given(address(callee), cap);
        emit Floor(left, cap, ref, got);
    }

    /// The 63/64 inference after a call: mode 0 a `STATICCALL` that runs out of gas, 1 a `STATICCALL` reverting empty at
    /// once, 2 a `CALL` into a callee writing new slots until out of gas (reservoir, then `gas_left`), 3 a `CALL` writing 3
    /// slots then reverting empty. Holds when `starved` is true exactly for 0 and 2.
    function infer(uint256 mode, uint256 salt) external {
        bytes memory d = mode == 0
            ? abi.encodeCall(Gas8037Callee.burn, ())
            : mode == 1
                ? abi.encodeCall(Gas8037Callee.writeThenRevert, (salt, 0))
                : mode == 2
                    ? abi.encodeCall(Gas8037Callee.write, (salt, type(uint256).max))
                    : abi.encodeCall(Gas8037Callee.writeThenRevert, (salt, 3));
        uint256 g = gasleft();
        bool ok;
        bytes memory err;
        if (mode < 2) (ok, err) = address(callee).staticcall(d);
        else (ok, err) = address(callee).call(d);
        emit Infer(mode, ok, !ok && err.length == 0 && gasleft() < g / 63);
    }

    /// `TokenCall.ok`: a `CALL` with `min(gas(), cap)` into a callee writing `n` new slots.
    function capped(uint256 cap, uint256 n, uint256 salt) external {
        address c = address(callee);
        bytes memory d = abi.encodeCall(Gas8037Callee.write, (salt, n));
        bool s;
        assembly ("memory-safe") {
            let g := gas()
            if gt(g, cap) { g := cap }
            s := call(g, c, 0, add(d, 0x20), mload(d), 0, 0)
        }
        emit Capped(cap, n, s);
    }

    /// `TokenCall.ok` against a hostile callee: what one capped call can draw in state gas.
    function cappedDrain(uint256 cap, uint256 salt) external {
        address c = address(callee);
        bytes memory d = abi.encodeCall(Gas8037Callee.drain, (salt));
        uint256 n;
        assembly ("memory-safe") {
            let g := gas()
            if gt(g, cap) { g := cap }
            if call(g, c, 0, add(d, 0x20), mload(d), 0, 32) { n := mload(0) }
        }
        emit Drained(cap, n);
    }

    /// EIP-8037 "`gas_left` can increase": a new slot written by a call, then cleared by a second call (its refill credited
    /// on the merge). A `g - gasleft()` across the second call underflows when it rises.
    function rise(uint256 salt) external {
        callee.write(salt, 1);
        uint256 g = gasleft();
        callee.clear(salt);
        emit Rise(g, gasleft());
    }
}
