// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {PoolWithdrawVk as VK} from "./PoolWithdrawVk.sol";

/// @title RESEARCH ONLY, UNAUDITED: a verifier of Jellyfish TurboPlonk / KZG proofs over BLS12-381 on the EIP-2537
///        precompiles (0x0c G1MSM, 0x0f PAIRING_CHECK), for one verifying key (`PoolWithdrawVk`, generated).
/// @notice Written from Jellyfish's Rust verifier (`jf-plonk` 0.8.0, `proof_system/verifier.rs`, MIT; PLONK paper §8.3)
///         for one proof, no Plookup: the `SolidityTranscript` challenges byte for byte, the linearization, one G1MSM over
///         every key and proof point (EIP-2537's subgroup check covers every proof point), one pairing check of two pairs.
///         Proof wire format (1,984 B): wires[5], prodPerm, quot[5], open, shiftedOpen (13 x 128 B, EIP-2537 G1), then
///         wire evals[5], sigma evals[4], permNext (10 x 32 B big-endian, each below r).
library PlonkVerifierBls {
    uint256 internal constant R = 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001;
    uint256 internal constant PROOF_BYTES = 1984;
    uint256 private constant P_WIRES = 0;
    uint256 private constant P_PERM = 640;
    uint256 private constant P_QUOT = 768;
    uint256 private constant P_OPEN = 1408;
    uint256 private constant P_SHIFT = 1536;
    uint256 private constant P_EVALS = 1664;
    uint256 private constant MSM_POINTS = 32;
    // Gas forwarded to each precompile (A-2): its price with a margin, so a refused input (a failing EIP-2537 call
    // consumes all it was given) costs a bounded amount, not the caller's whole gas. Twice the price without
    // EIP-2537's MSM discount (12,000 per G1 point), twice the pairing price (37,700 + 32,600 per pair), and modexp
    // (EIP-7883, a 32-byte modulus and exponent: about 4,100) bounded at 10,000. A chain pricing above these bounds
    // refuses every proof: the spec fixes them per chain from its prices.
    uint256 private constant GAS_MSM_32 = 2 * 32 * 12_000;
    uint256 private constant GAS_MSM_2 = 2 * 2 * 12_000;
    uint256 private constant GAS_PAIRING_2 = 2 * (37_700 + 2 * 32_600);
    uint256 private constant GAS_MODEXP = 10_000;

    /// A refused proof: a bad length, a scalar `>= r`, a point a precompile refuses, a zero denominator, a failed
    /// pairing (the pool maps `false` to the same selector).
    error BadProof();
    /// A precompile answered "success, empty": the chain does not have it.
    error PrecompileMissing();

    struct Ch {
        uint256 beta;
        uint256 gamma;
        uint256 alpha;
        uint256 zeta;
        uint256 v;
        uint256 u;
    }

    /// `e` = the proof's ten evaluations: w0..w4, sigma0..sigma3, permNext.
    struct St {
        uint256[10] e;
        uint256 vanish;
        uint256 l1;
        uint256 pi;
        uint256 alpha2;
    }

    function verify(uint256[6] memory pi, bytes calldata proof) internal view returns (bool) {
        if (proof.length != PROOF_BYTES) return false;
        St memory st;
        for (uint256 i; i < 6; ++i) {
            if (pi[i] >= R) return false;
        }
        for (uint256 i; i < 10; ++i) {
            st.e[i] = uint256(bytes32(proof[P_EVALS + 32 * i:P_EVALS + 32 * i + 32]));
            if (st.e[i] >= R) return false;
        }
        Ch memory c = _challenges(pi, proof);
        _lagrange(st, c, pi);
        bytes memory negB = _msmB(st, c, proof);
        bytes memory a = _msmA(c, proof);
        return _pairing(a, negB);
    }

    // ------------------------------------------------------------------ transcript (Jellyfish SolidityTranscript)

    /// A commitment as the transcript appends it: x48 ‖ y48 (the EIP-2537 form without its pads).
    function _g96(bytes calldata proof, uint256 o) private pure returns (bytes memory) {
        return abi.encodePacked(proof[o + 16:o + 64], proof[o + 80:o + 128]);
    }

    function _challenges(uint256[6] memory pi, bytes calldata proof) private pure returns (Ch memory c) {
        bytes memory w = abi.encodePacked(
            _g96(proof, P_WIRES), _g96(proof, P_WIRES + 128), _g96(proof, P_WIRES + 256), _g96(proof, P_WIRES + 384)
        );
        bytes32 s = keccak256(
            abi.encodePacked(
                bytes32(0),
                VK.TRANSCRIPT_PREFIX,
                pi[0],
                pi[1],
                pi[2],
                pi[3],
                pi[4],
                pi[5],
                w,
                _g96(proof, P_WIRES + 512)
            )
        );
        c.beta = uint256(s) % R;
        s = keccak256(abi.encodePacked(s));
        c.gamma = uint256(s) % R;
        s = keccak256(abi.encodePacked(s, _g96(proof, P_PERM)));
        c.alpha = uint256(s) % R;
        bytes memory q = abi.encodePacked(
            _g96(proof, P_QUOT), _g96(proof, P_QUOT + 128), _g96(proof, P_QUOT + 256), _g96(proof, P_QUOT + 384)
        );
        s = keccak256(abi.encodePacked(s, q, _g96(proof, P_QUOT + 512)));
        c.zeta = uint256(s) % R;
        s = keccak256(abi.encodePacked(s, proof[P_EVALS:P_EVALS + 320]));
        c.v = uint256(s) % R;
        s = keccak256(abi.encodePacked(s, _g96(proof, P_OPEN), _g96(proof, P_SHIFT)));
        c.u = uint256(s) % R;
    }

    // ------------------------------------------------------------------ scalars

    /// `Z_H(zeta)`, `L_0(zeta)` and `PI(zeta) = sum_i pi_i L_i(zeta)`, `L_i(z) = Z_H(z) w^i / (n (z - w^i))`.
    function _lagrange(St memory st, Ch memory c, uint256[6] memory pi) private view {
        uint256 zn = c.zeta;
        for (uint256 i = 1; i < VK.N; i <<= 1) {
            zn = mulmod(zn, zn, R);
        }
        st.vanish = addmod(zn, R - 1, R);
        uint256[6] memory d;
        uint256[6] memory wi;
        wi[0] = 1;
        for (uint256 i; i < 6; ++i) {
            if (i > 0) wi[i] = mulmod(wi[i - 1], VK.OMEGA, R);
            d[i] = mulmod(VK.N, addmod(c.zeta, R - wi[i], R), R);
        }
        _batchInv(d);
        for (uint256 i; i < 6; ++i) {
            uint256 li = mulmod(mulmod(st.vanish, wi[i], R), d[i], R);
            if (i == 0) st.l1 = li;
            st.pi = addmod(st.pi, mulmod(li, pi[i], R), R);
        }
        st.alpha2 = mulmod(c.alpha, c.alpha, R);
    }

    /// The scalars of `-B` (Jellyfish `batch_verify_opening_proofs` with one proof): every term of
    /// `B = zeta [open] + u zeta w [shifted] + [linearization + v-combined openings] - eval [g]`, negated.
    function _msmB(St memory st, Ch memory c, bytes calldata proof) private view returns (bytes memory) {
        bytes memory m = new bytes(MSM_POINTS * 160);
        _selectors(m, st.e);
        // v powers: wires get v^1..v^5, sigma0..3 get v^6..v^9
        uint256[10] memory vp;
        vp[1] = c.v;
        for (uint256 i = 2; i < 10; ++i) {
            vp[i] = mulmod(vp[i - 1], c.v, R);
        }
        _sigmas(m, st.e, c, vp);
        for (uint256 i; i < 5; ++i) {
            _ptCd(m, 18 + i, proof, P_WIRES + 128 * i, vp[1 + i]);
        }
        _ptCd(m, 23, proof, P_PERM, _permScalar(st, c));
        _quot(m, st, c, proof);
        _ptCd(m, 29, proof, P_OPEN, c.zeta);
        _ptCd(m, 30, proof, P_SHIFT, mulmod(mulmod(c.u, c.zeta, R), VK.OMEGA, R));
        _ptMem(m, 31, VK.G, 0, R - _eval(st, c, vp));
        // negate every scalar: the MSM returns -B
        assembly ("memory-safe") {
            for { let i := 0 } lt(i, MSM_POINTS) { i := add(i, 1) } {
                let p := add(add(m, 32), add(mul(i, 160), 128))
                mstore(p, mod(sub(R, mload(p)), R))
            }
        }
        return _call(0x0c, m, 128, GAS_MSM_32);
    }

    /// Selectors in key order q_lc[4], q_mul[2], q_hash[4], q_o, q_c, q_ecc.
    function _selectors(bytes memory m, uint256[10] memory e) private pure {
        uint256 w01 = mulmod(e[0], e[1], R);
        uint256 w23 = mulmod(e[2], e[3], R);
        uint256[13] memory qs = [
            e[0],
            e[1],
            e[2],
            e[3],
            w01,
            w23,
            _pow5(e[0]),
            _pow5(e[1]),
            _pow5(e[2]),
            _pow5(e[3]),
            R - e[4],
            1,
            mulmod(mulmod(w01, w23, R), e[4], R)
        ];
        bytes memory sel = VK.SELECTORS;
        for (uint256 i; i < 13; ++i) {
            _ptMem(m, i, sel, 128 * i, qs[i]);
        }
    }

    /// sigma0..3: v^6..v^9; the last sigma: -alpha beta permNext prod_{i<4} (beta sigma_i + gamma + w_i).
    function _sigmas(bytes memory m, uint256[10] memory e, Ch memory c, uint256[10] memory vp) private pure {
        bytes memory sig = VK.SIGMAS;
        for (uint256 i; i < 4; ++i) {
            _ptMem(m, 13 + i, sig, 128 * i, vp[6 + i]);
        }
        uint256 acc = mulmod(mulmod(c.alpha, c.beta, R), e[9], R);
        for (uint256 i; i < 4; ++i) {
            uint256 t = addmod(mulmod(c.beta, e[5 + i], R), c.gamma, R);
            acc = mulmod(acc, addmod(t, e[i], R), R);
        }
        _ptMem(m, 17, sig, 512, R - acc);
    }

    /// prodPerm: alpha^2 L1 + alpha prod_{i<5} (beta k_i zeta + gamma + w_i) + u (its opening at zeta w).
    function _permScalar(St memory st, Ch memory c) private pure returns (uint256) {
        uint256[5] memory k = [VK.K0, VK.K1, VK.K2, VK.K3, VK.K4];
        uint256 acc = c.alpha;
        for (uint256 i; i < 5; ++i) {
            uint256 t = addmod(mulmod(mulmod(c.beta, k[i], R), c.zeta, R), c.gamma, R);
            acc = mulmod(acc, addmod(t, st.e[i], R), R);
        }
        return addmod(addmod(mulmod(st.alpha2, st.l1, R), acc, R), c.u, R);
    }

    /// Split quotient: -Z_H(zeta) zeta^{(n+2) i}.
    function _quot(bytes memory m, St memory st, Ch memory c, bytes calldata proof) private pure {
        uint256 zn2 = mulmod(mulmod(addmod(1, st.vanish, R), c.zeta, R), c.zeta, R);
        uint256 coeff = R - st.vanish;
        for (uint256 i; i < 5; ++i) {
            _ptCd(m, 24 + i, proof, P_QUOT + 128 * i, coeff);
            coeff = mulmod(coeff, zn2, R);
        }
    }

    /// `eval = -r0 + sum_{i=1..5} v^i w_{i-1} + sum_{i=6..9} v^i sigma_{i-6} + u permNext`, with the linearization's
    /// constant `r0 = PI - alpha^2 L1 - alpha permNext (gamma + w4) prod_{i<4} (gamma + w_i + beta sigma_i)`.
    function _eval(St memory st, Ch memory c, uint256[10] memory vp) private pure returns (uint256 ev) {
        uint256[10] memory e = st.e;
        uint256 acc = mulmod(mulmod(c.alpha, e[9], R), addmod(c.gamma, e[4], R), R);
        for (uint256 i; i < 4; ++i) {
            uint256 t = addmod(c.gamma, e[i], R);
            acc = mulmod(acc, addmod(t, mulmod(c.beta, e[5 + i], R), R), R);
        }
        uint256 r0 = addmod(addmod(st.pi, R - mulmod(st.alpha2, st.l1, R), R), R - acc, R);
        ev = R - r0;
        for (uint256 i; i < 9; ++i) {
            ev = addmod(ev, mulmod(vp[1 + i], e[i], R), R);
        }
        ev = addmod(ev, mulmod(c.u, e[9], R), R);
    }

    /// `A = [open] + u [shifted]`.
    function _msmA(Ch memory c, bytes calldata proof) private view returns (bytes memory) {
        bytes memory m = new bytes(2 * 160);
        _ptCd(m, 0, proof, P_OPEN, 1);
        _ptCd(m, 1, proof, P_SHIFT, c.u);
        return _call(0x0c, m, 128, GAS_MSM_2);
    }

    /// `e(A, [tau]_2) e(-B, [1]_2) == 1`.
    function _pairing(bytes memory a, bytes memory negB) private view returns (bool) {
        bytes memory r = _call(0x0f, abi.encodePacked(a, VK.BETA_H, negB, VK.H), 32, GAS_PAIRING_2);
        return uint256(bytes32(r)) == 1;
    }

    // ------------------------------------------------------------------ helpers

    function _pow5(uint256 x) private pure returns (uint256) {
        uint256 x2 = mulmod(x, x, R);
        return mulmod(mulmod(x2, x2, R), x, R);
    }

    /// In place, one modexp: Montgomery's batch inversion (every input non-zero, else the call reverts).
    function _batchInv(uint256[6] memory d) private view {
        uint256[6] memory pre;
        uint256 acc = 1;
        for (uint256 i; i < 6; ++i) {
            pre[i] = acc;
            acc = mulmod(acc, d[i], R);
        }
        if (acc == 0) revert BadProof();
        uint256 inv = uint256(
            bytes32(_call(0x05, abi.encodePacked(uint256(32), uint256(32), uint256(32), acc, R - 2, R), 32, GAS_MODEXP))
        );
        for (uint256 i = 6; i > 0; --i) {
            uint256 di = d[i - 1];
            d[i - 1] = mulmod(inv, pre[i - 1], R);
            inv = mulmod(inv, di, R);
        }
    }

    /// A precompile call that must succeed with exactly `outLen` bytes: a failure is a refused input (`BadProof`), a
    /// short answer a missing precompile (a chain without it answers "success, empty": `PrecompileMissing`).
    function _call(uint256 addr, bytes memory input, uint256 outLen, uint256 gasCap)
        private
        view
        returns (bytes memory out)
    {
        bool ok;
        uint256 n;
        out = new bytes(outLen);
        assembly ("memory-safe") {
            ok := staticcall(gasCap, addr, add(input, 32), mload(input), add(out, 32), outLen)
            n := returndatasize()
        }
        if (!ok) revert BadProof();
        if (n != outLen) revert PrecompileMissing();
    }

    function _ptCd(bytes memory m, uint256 k, bytes calldata proof, uint256 off, uint256 s) private pure {
        assembly ("memory-safe") {
            let d := add(add(m, 32), mul(k, 160))
            calldatacopy(d, add(proof.offset, off), 128)
            mstore(add(d, 128), s)
        }
    }

    function _ptMem(bytes memory m, uint256 k, bytes memory src, uint256 off, uint256 s) private pure {
        assembly ("memory-safe") {
            let d := add(add(m, 32), mul(k, 160))
            mcopy(d, add(add(src, 32), off), 128)
            mstore(add(d, 128), s)
        }
    }
}
