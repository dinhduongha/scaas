// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {IZetherToken} from "../IZetherToken.sol";
import {IZetherPool} from "./IZetherPool.sol";
import {IZetherPoolVerifier} from "./IZetherPoolVerifier.sol";
import {ZetherPoolKeys} from "./keys/ZetherPoolKeys.sol";

/// @title The pool verifier set (controller call 2): the pool's PLONK verifier (anonymity core spec ZAP-0035, ZAP-0036,
///        ZAP-0037, ZAP-0070) with the release key libraries `ZetherPoolKeys` linked into it: Jellyfish TurboPlonk / KZG over
///        BLS12-381 on the EIP-2537 precompiles, for any key served by `_keyBytes` as ZAP-0009's digest preimage (the key
///        words the token hashes are the ones verified with). UNAUDITED.
/// @notice Written from L0's reference verifier (`clients/zether-prover/pool/src/plonk/verifier.rs`, itself from
///         `jf-plonk` 0.8.0, MIT) and the spike's `PlonkVerifierBls`. Proof (1,984 B): wires[5], prodPerm, quot[5], open,
///         shiftedOpen (13 x 128 B, EIP-2537 G1), then the evaluations w[5], sigma[4], permNext (10 x 32 B, each `< r`).
///         Every public input and evaluation `< r`; no proof point the identity; every point an input of the G1MSM or
///         the pairing (`open`, the G1ADD operand, is in the G1MSM of `B`); every precompile answer's length checked;
///         all gas forwarded (no per-chain bound). The commit-and-prove column (ZAP-0038): as many `cCp_k` as the key's
///         commitment list (0, 1 or 2, ZAP-0064's order), each absorbed after the wires and before `β`, its evaluation
///         `π_k(ζ)` (32 B after permNext, `< r`) absorbed before `v` and added to `PI(ζ)`, `cCp_k` batched into the
///         opening at `ζ` under `v^{10+k}`; the proof 1,984 B plus 32 per column.
contract ZetherPoolVerifier is IZetherPoolVerifier {
    uint256 internal constant R = 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001;
    /// `7^((r - 1) / 2^32)`, arkworks' two-adic root of unity of BLS12-381's scalar field.
    uint256 internal constant TWO_ADIC_ROOT = 0x16a2a19edfe81f20d09b681922c813b4b63683508c2280b93829971f439f0d2b;
    /// `(p - 1) / 2` of the base field as two words (high 16 bytes, low 32): G2 compression's sign rule.
    uint256 private constant HALF_P_HI = 0x0d0088f51cbff34d258dd3db21a5d66b;
    uint256 private constant HALF_P_LO = 0xb23ba5c279c2895fb39869507b587b120f55ffff58a9ffffdcff7fffffffd555;

    uint256 private constant PROOF_BYTES = 1984;
    uint256 private constant P_WIRES = 0;
    uint256 private constant P_PERM = 640;
    uint256 private constant P_QUOT = 768;
    uint256 private constant P_OPEN = 1408;
    uint256 private constant P_SHIFT = 1536;
    uint256 private constant P_EVALS = 1664;

    /// ZAP-0009's PLONK preimage: the tag, `u8 circuitId`, `u64be` domain size, `u64be` input count, the sigma, selector
    /// and `k` lists (each after its `u32be` length), `G1(g)`, `G2(h)`, `G2(β·h)`, the commitment list's length.
    bytes30 private constant KEY_TAG = "SCAAS-ZETHER-POOL-KEY-PLONK-V1";
    uint256 private constant K_ID = 30;
    uint256 private constant K_DOMAIN = 31;
    uint256 private constant K_INPUTS = 39;
    uint256 private constant K_SIG = 47;
    uint256 private constant K_SEL = 691;
    uint256 private constant K_K = 2359;
    uint256 private constant K_G = 2523;
    uint256 private constant K_H = 2651;
    uint256 private constant K_BH = 2907;
    uint256 private constant K_CP = 3163;
    uint256 private constant KEY_BYTES = 3167;
    /// Per column `u8(role) ‖ u32be(row) ‖ G1(B_1)`, then once `G1(B_2) ‖ G1(B_3)`.
    uint256 private constant KEY_CP_ROW = 133;
    uint256 private constant KEY_CP_TAIL = 256;
    uint256 private constant MAX_CP = 2;

    // ------------------------------------------------------------------ the support probe (ZAP-0037, PWR-0002)

    /// The least gas limit with which `isSupportedOnThisChain()` answers `true` where the precompiles are, bisected on a
    /// twin whose floor is 0 (`test_probeGasIsBisectedFloor`); `probeGas()` is it plus 10 %.
    uint256 internal constant PROBE_FLOOR = 728_153;
    /// The cap of each G1MSM refusal call, as `ZetherVerifier.isSupportedOnThisChain` has it.
    uint256 internal constant G1MSM_REFUSAL_GAS = 100_000;
    /// The cap of each pairing refusal call, of the same form: about four times EIP-2537's price of one pair (70,300).
    uint256 internal constant PAIRING_REFUSAL_GAS = 300_000;
    bytes private constant G1_GEN =
        hex"0000000000000000000000000000000017f1d3a73197d7942695638c4fa9ac0fc3688c4f9774b905a14e3a3f171bac586c55e83ff97a1aeffb3af00adb22c6bb0000000000000000000000000000000008b3f481e3aaa0f1a09e30ed741d8ae4fcf5e095d5d00af600db18cb2c04b3edd03cc744a2888ae40caa232946c5e7e1";
    bytes private constant G1_GEN_NEG =
        hex"0000000000000000000000000000000017f1d3a73197d7942695638c4fa9ac0fc3688c4f9774b905a14e3a3f171bac586c55e83ff97a1aeffb3af00adb22c6bb00000000000000000000000000000000114d1d6855d545a8aa7d76c8cf2e21f267816aef1db507c96655b9d5caac42364e6f38ba0ecb751bad54dcd6b939c2ca";
    bytes private constant G2_GEN =
        hex"00000000000000000000000000000000024aa2b2f08f0a91260805272dc51051c6e47ad4fa403b02b4510b647ae3d1770bac0326a805bbefd48056c8c121bdb80000000000000000000000000000000013e02b6052719f607dacd3a088274f65596bd0d09920b61ab5da61bbdc7f5049334cf11213945d57e5ac7d055d042b7e000000000000000000000000000000000ce5d527727d6e118cc9cdc6da2e351aadfd9baa8cbdd3a76d429a695160d12c923ac9cc3baca289e193548608b82801000000000000000000000000000000000606c4a02ea734cc32acd2b02bc28b99cb3e287e85a763af267492ab572e99ab3f370d275cec1da1aaa9075ff05f79be";
    /// On the curve, off the subgroup (L0's `points.json`, `g1.offSubgroup`).
    bytes private constant G1_OFF_SUBGROUP =
        hex"000000000000000000000000000000001928f3beb93519eecf0145da903b40a4c97dca00b21f12ac0df3be9116ef2ef27b2ae6bcd4c5bc2d54ef5a70627efcba00000000000000000000000000000000064de66f280c50b325cc6646dc89e049c377717852fdd92e27cd38b33a6caa376af01bb74ccd88b93519b8f0722982cc";
    /// On the twist, off the subgroup: the simplified SWU map of `u = 5 + 7i` before the cofactor is cleared.
    bytes private constant G2_OFF_SUBGROUP =
        hex"0000000000000000000000000000000000c85d5ad55709df9f7add6bbc1dab8537bca1f7a08dda2803047fb0ec79bc4fb114440efcc4459cb41400ed6d01d98c0000000000000000000000000000000000b383ec2171a4820ffb284d92c5c046080227eb5b60ed71db04d7d0e78fb20889f265ae5e061669811569a6a6c4918a00000000000000000000000000000000148b911d5344771d62d920b03cd0b46e1a1e58c02eea292d068c59b6a20e73726f24bb5323dbcf1322299d5bb8cca53900000000000000000000000000000000015973f0ea10e3a66091f305bf042d84688a13c9baefc6cef4d83bf1e34b66b205d53d208d0748fc3e6e09eb2e1ea694";
    /// `(0, 2)`: on the curve, of order 3, off the subgroup (`ZetherVerifier`'s refusal input); 128 bytes, so the two
    /// G1MSM refusal inputs (160 and 320 bytes) fail on the subgroup check, never on their length (review S-8).
    bytes private constant G1_ORDER3 =
        hex"0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000002";

    struct Ch {
        uint256 beta;
        uint256 gamma;
        uint256 alpha;
        uint256 zeta;
        uint256 v;
        uint256 u;
    }

    /// `e` = w0..w4, sigma0..sigma3, permNext, then `π_k(ζ)` per column; `cp` the column count.
    struct St {
        uint256[12] e;
        uint256 cp;
        uint256 n;
        uint256 omega;
        uint256 vanish;
        uint256 l1;
        uint256 pi;
        uint256 alpha2;
    }

    /// ZAP-0009's `POOL_KEY_DIGESTS[0..18]`: each key's digest under the release string, the EIP-4844 2^15 sub-transcript
    /// (its extraction, `POOL_TRANSCRIPT_SHA256`), as L0's `keys-release.json` and `keys::POOL_KEY_DIGESTS` hold them; 32
    /// bytes a circuit, in `circuitId` order (`PoolRelease.t.sol` pins both).
    bytes internal constant RELEASE_KEY_DIGESTS =
        hex"aea904caca5bc1a5f2084a9e2f5387a205f01d03ca3175ecfabd6214fe827962a39e2de6896e8bac40a3dc5743a7fa9e6bbd8b36a1869117a51c490ce749e330ed31b9f1e19582b3698e588b322cb89de89c1fb00eac06c6f289b50398a054aca795a0f31c9a05046d8cbfc2221a36ffa6a594ef8375a757fef1316b175ba10806bb68c48409ccb53afd76cd85b56d9d9e38e12025136362b297eb98a1ee0ec168e13769532a3b0354df24b4a58beeb59a19a96560db9d6407973ec19a6612809b2303abbb5903efb651aa8ca2cf493bc7d0e2b0705db9067de2e793a31d1b31c2357a499d8a9bc40b99416194b6468bf767ed08a0d8c867f7c43df938411c1f7bb2e92e9412f9fbe0f5fa3b552d45c69a72e1357abd306f7676ad4ee890dfe24c9ba5ec278b3dbe4b9f0c6d1709ab15c2edf4f4c8dc625ade028aa03e340818f3abc3f8691d6938077d47217d39fec78276a6cdbd56a2f04909a2d73daca6c822e9556aa4d8ae9c7d8466b803b77475c90fdd6792646c96f15ef59b1b480dbd34666fed37d317cff2f22db8afff068394cc539e3f901d55bc33289350fac6cdcea9fab13657ad036032636f7924701174286edef0c0fec6583999111d1d2518d3b77c53ade5e2566ffc59c7fa2033ed3522ce7e4a5fef3d476f584d91dddbbcf484677abfca77d2161059d9db76e08d0d646660c9be988ee60c643bf15604551558496143f1c03a94d1d142e13c15aa30c4157458d607dea89556a24c86150c97e5d6ee5fe84155d27c39478dae3270de5e23ab47c575748aad3c975761e6a102e02fd315b05cf8e9840b4e284932e18dabde83048579a55d305aef16f609b8";
    /// ZAP-0009 / ZAP-0041: the sha256 of the release's final transcript, the committed extraction
    /// `smartcontracts/vectors/zether-pool/srs/eip4844-2p15.json` of the EIP-4844 2^15 sub-transcript (L0's
    /// `setup::POOL_TRANSCRIPT_SHA256`; the published `transcript.json`'s own hash is the extract tool's provenance only).
    bytes32 internal constant RELEASE_TRANSCRIPT_SHA256 =
        0xfcb5f57e7053176200fda87835cd635b218f7c2753aa7f36ae1a7dfa3cb57706;

    /// The digest preimage of `circuitId`'s key (ZAP-0009), served by the key libraries linked into the set.
    function _keyBytes(uint8 circuitId) internal view virtual returns (bytes memory) {
        return ZetherPoolKeys.keyBytes(circuitId);
    }

    /// @inheritdoc IZetherPoolVerifier
    function POOL_KEY_DIGESTS(uint8 circuitId) external view virtual returns (bytes32 d) {
        if (circuitId >= 19) revert ZetherPoolKeys.NoKey(circuitId);
        bytes memory t = RELEASE_KEY_DIGESTS;
        assembly ("memory-safe") {
            d := mload(add(add(t, 32), mul(circuitId, 32)))
        }
    }

    /// @inheritdoc IZetherPoolVerifier
    function POOL_TRANSCRIPT_SHA256() external view virtual returns (bytes32) {
        return RELEASE_TRANSCRIPT_SHA256;
    }

    /// The probe's floor (a twin sets 0 to bisect it).
    function _probeFloor() internal view virtual returns (uint256) {
        return PROBE_FLOOR;
    }

    /// @inheritdoc IZetherPoolVerifier
    function probeGas() external view returns (uint256) {
        return _probeFloor() * 110 / 100;
    }

    /// @inheritdoc IZetherPoolVerifier
    /// @dev The must-succeed calls (G1ADD, the two valid G1MSM, the two pairing answers) forward all their gas and
    ///      revert `ProbeGasLow` when they fail; an answer of another length (an empty account) or value is `false`.
    ///      Each refusal call (two G1MSM, two pairing) has its cap; taken, it is `false`; starved, it counts as a
    ///      refusal (a faulty precompile is outside the threat model, ARCH-POS-0038).
    function isSupportedOnThisChain() external view returns (bool) {
        if (gasleft() < _probeFloor()) revert IZetherPool.ProbeGasLow(gasleft());
        bytes memory g = G1_GEN;
        bytes memory sum = _must(_g1AddAt(), bytes.concat(g, g));
        if (sum.length != 128 || _zero128(sum)) return false;
        bytes memory out = _must(_g1MsmAt(), abi.encodePacked(g, uint256(2)));
        if (keccak256(out) != keccak256(sum)) return false;
        out = _must(_g1MsmAt(), abi.encodePacked(g, uint256(1), g, uint256(0)));
        if (keccak256(out) != keccak256(g)) return false;
        if (_taken(_g1MsmAt(), G1MSM_REFUSAL_GAS, abi.encodePacked(G1_ORDER3, uint256(1)))) return false;
        if (_taken(_g1MsmAt(), G1MSM_REFUSAL_GAS, abi.encodePacked(g, uint256(1), G1_ORDER3, uint256(0)))) {
            return false;
        }
        out = _must(_pairingAt(), bytes.concat(g, G2_GEN, G1_GEN_NEG, G2_GEN));
        if (out.length != 32 || uint256(bytes32(out)) != 1) return false;
        out = _must(_pairingAt(), bytes.concat(g, G2_GEN));
        if (out.length != 32 || uint256(bytes32(out)) != 0) return false;
        if (_taken(_pairingAt(), PAIRING_REFUSAL_GAS, bytes.concat(G1_OFF_SUBGROUP, G2_GEN))) return false;
        return !_taken(_pairingAt(), PAIRING_REFUSAL_GAS, bytes.concat(g, G2_OFF_SUBGROUP));
    }

    /// A call that must succeed, all gas forwarded: a failure is `ProbeGasLow` (more gas cures it), never `false`.
    function _must(address at, bytes memory input) private view returns (bytes memory out) {
        bool ok;
        (ok, out) = at.staticcall(input);
        if (!ok) revert IZetherPool.ProbeGasLow(gasleft());
    }

    /// A refusal call under its cap: `true` when the precompile took the input.
    function _taken(address at, uint256 cap, bytes memory input) private view returns (bool ok) {
        (ok,) = at.staticcall{gas: cap}(input);
    }

    function _zero128(bytes memory b) private pure returns (bool) {
        return keccak256(b) == keccak256(new bytes(128));
    }

    /// The key library's own report of `circuitId`'s digest.
    function _keyDigest(uint8 circuitId) internal view virtual returns (bytes32) {
        return ZetherPoolKeys.keyDigest(circuitId);
    }

    /// @inheritdoc IZetherPoolVerifier
    function keyBytes(uint8 circuitId) external view returns (bytes memory) {
        return _keyBytes(circuitId);
    }

    /// @inheritdoc IZetherPoolVerifier
    function keyDigest(uint8 circuitId) external view returns (bytes32) {
        return _keyDigest(circuitId);
    }

    function _g1AddAt() internal view virtual returns (address) {
        return address(0x0b);
    }

    function _g1MsmAt() internal view virtual returns (address) {
        return address(0x0c);
    }

    function _pairingAt() internal view virtual returns (address) {
        return address(0x0f);
    }

    /// @inheritdoc IZetherPoolVerifier
    function verify(
        uint8 circuitId,
        uint256[] calldata publicInputs,
        IZetherToken.G1[] calldata cCp,
        bytes calldata proof
    ) external view {
        _verify(circuitId, publicInputs, cCp, proof);
    }

    function _verify(
        uint8 circuitId,
        uint256[] calldata publicInputs,
        IZetherToken.G1[] calldata cCp,
        bytes calldata proof
    ) internal view {
        bytes memory key = _keyBytes(circuitId);
        St memory st;
        _readKey(key, circuitId, publicInputs.length, cCp.length, st);
        if (proof.length != PROOF_BYTES + 32 * st.cp) revert BadProof();
        for (uint256 i; i < publicInputs.length; ++i) {
            if (publicInputs[i] >= R) revert BadProof();
        }
        for (uint256 i; i < 10 + st.cp; ++i) {
            st.e[i] = uint256(bytes32(proof[P_EVALS + 32 * i:P_EVALS + 32 * i + 32]));
            if (st.e[i] >= R) revert BadProof();
        }
        for (uint256 o; o < P_EVALS; o += 128) {
            if (_isIdentity(proof, o)) revert BadProof();
        }
        for (uint256 k; k < st.cp; ++k) {
            if (_isIdentityG1(cCp[k])) revert BadProof();
        }
        Ch memory c = _challenges(key, publicInputs, cCp, proof);
        _lagrange(st, c, publicInputs);
        bytes memory m = new bytes((32 + st.cp) * 160);
        _cols(m, cCp, c.v);
        bytes memory negB = _msmB(m, key, st, c, proof);
        _pairing(key, _msmA(c, proof), negB);
    }

    /// The transcript's verifying-key header (ZAP-0035, A-1): `u32` field bits (255), `u64` domain size, `u64` input
    /// count, 12 zero bytes, big-endian.
    function _header(uint64 domain, uint64 inputs) internal pure returns (bytes32) {
        return bytes32((uint256(255) << 224) | (uint256(domain) << 160) | (uint256(inputs) << 96));
    }

    // ------------------------------------------------------------------ the key

    /// The key's shape, the column count equal to the key's commitment list (at most two, ZAP-0064), the domain a power
    /// of two up to `2^32` and its generator.
    function _readKey(bytes memory key, uint8 circuitId, uint256 inputs, uint256 cols, St memory st) private pure {
        if (key.length < KEY_BYTES || bytes30(_word(key, 0)) != KEY_TAG) revert BadProof();
        uint256 cp = _u32(key, K_CP);
        if (cp != cols || cp > MAX_CP || key.length != KEY_BYTES + (cp == 0 ? 0 : KEY_CP_ROW * cp + KEY_CP_TAIL)) {
            revert BadProof();
        }
        st.cp = cp;
        if (uint8(bytes1(_word(key, K_ID))) != circuitId) revert BadProof();
        if (_u32(key, K_SIG) != 5 || _u32(key, K_SEL) != 13 || _u32(key, K_K) != 5) revert BadProof();
        uint256 n = uint64(bytes8(_word(key, K_DOMAIN)));
        if (n < 2 || n > 1 << 32 || n & (n - 1) != 0 || uint64(bytes8(_word(key, K_INPUTS))) != inputs) {
            revert BadProof();
        }
        st.n = n;
        uint256 w = TWO_ADIC_ROOT;
        for (uint256 m = n; m < 1 << 32; m <<= 1) {
            w = mulmod(w, w, R);
        }
        st.omega = w;
    }

    /// `β·h` as arkworks' compressed G2 (96 bytes: `x.c1 ‖ x.c0`, the top bits of the first byte 0x80 compressed,
    /// 0x20 when `y` is the larger of `±y`, `c1` compared first), the form the transcript absorbs.
    function _g2Compressed(bytes memory key) internal pure returns (bytes memory out) {
        out = new bytes(96);
        uint256 y1hi = uint256(_word(key, K_BH + 192));
        uint256 y1lo = uint256(_word(key, K_BH + 224));
        (uint256 hi, uint256 lo) =
            y1hi | y1lo != 0 ? (y1hi, y1lo) : (uint256(_word(key, K_BH + 128)), uint256(_word(key, K_BH + 160)));
        bool larger = hi > HALF_P_HI || (hi == HALF_P_HI && lo > HALF_P_LO);
        assembly ("memory-safe") {
            let k := add(add(key, 32), K_BH)
            let o := add(out, 32)
            mcopy(o, add(k, 80), 48) // x.c1
            mcopy(add(o, 48), add(k, 16), 48) // x.c0
            mstore8(o, or(byte(0, mload(o)), or(0x80, mul(larger, 0x20))))
        }
    }

    // ------------------------------------------------------------------ transcript (Jellyfish SolidityTranscript)

    /// The bytes hashed into `β`: state 0 ‖ header ‖ G2(β·h) compressed ‖ k[5] ‖ selectors[13] ‖ sigmas[5] ‖ public ‖
    /// wires[5] ‖ cCp[k] (ZAP-0038, in ZAP-0064's order).
    function _betaPreimage(
        bytes memory key,
        uint256[] calldata pi,
        IZetherToken.G1[] calldata cCp,
        bytes calldata proof
    ) internal pure returns (bytes memory b) {
        b = new bytes(32 + 32 + 96 + 160 + 13 * 96 + 5 * 96 + 32 * pi.length + 5 * 96 + 96 * cCp.length);
        bytes memory g2 = _g2Compressed(key);
        bytes32 h = _header(uint64(bytes8(_word(key, K_DOMAIN))), uint64(pi.length));
        assembly ("memory-safe") {
            let d := add(b, 64)
            mstore(d, h)
            mcopy(add(d, 32), add(g2, 32), 96)
            d := add(d, 128)
            let k := add(key, 32)
            mcopy(d, add(k, add(K_K, 4)), 160)
            d := add(d, 160)
            for { let i := 0 } lt(i, 13) { i := add(i, 1) } {
                let s := add(k, add(add(K_SEL, 4), mul(i, 128)))
                mcopy(d, add(s, 16), 48)
                mcopy(add(d, 48), add(s, 80), 48)
                d := add(d, 96)
            }
            for { let i := 0 } lt(i, 5) { i := add(i, 1) } {
                let s := add(k, add(add(K_SIG, 4), mul(i, 128)))
                mcopy(d, add(s, 16), 48)
                mcopy(add(d, 48), add(s, 80), 48)
                d := add(d, 96)
            }
            calldatacopy(d, pi.offset, mul(pi.length, 32))
            d := add(d, mul(pi.length, 32))
            for { let i := 0 } lt(i, 5) { i := add(i, 1) } {
                let s := add(proof.offset, add(P_WIRES, mul(i, 128)))
                calldatacopy(d, add(s, 16), 48)
                calldatacopy(add(d, 48), add(s, 80), 48)
                d := add(d, 96)
            }
            for { let i := 0 } lt(i, cCp.length) { i := add(i, 1) } {
                let s := add(cCp.offset, mul(i, 128))
                calldatacopy(d, add(s, 16), 48)
                calldatacopy(add(d, 48), add(s, 80), 48)
                d := add(d, 96)
            }
        }
    }

    function _challenges(bytes memory key, uint256[] calldata pi, IZetherToken.G1[] calldata cCp, bytes calldata proof)
        private
        pure
        returns (Ch memory c)
    {
        bytes32 s = keccak256(_betaPreimage(key, pi, cCp, proof));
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
        // w[5] ‖ sigma[4] ‖ permNext ‖ π_k(ζ) (the length checked: 32 per column)
        s = keccak256(abi.encodePacked(s, proof[P_EVALS:]));
        c.v = uint256(s) % R;
        s = keccak256(abi.encodePacked(s, _g96(proof, P_OPEN), _g96(proof, P_SHIFT)));
        c.u = uint256(s) % R;
    }

    /// A commitment as the transcript absorbs it: `x ‖ y`, 48 bytes each (the EIP-2537 form without its pads).
    function _g96(bytes calldata proof, uint256 o) private pure returns (bytes memory) {
        return abi.encodePacked(proof[o + 16:o + 64], proof[o + 80:o + 128]);
    }

    // ------------------------------------------------------------------ scalars

    /// `Z_H(ζ)` (refused at 0: `ζ` in the domain), `L_0(ζ)` and `PI(ζ) = Σ_i pi_i L_i(ζ) + Σ_k π_k(ζ)`,
    /// `L_i(ζ) = Z_H(ζ) ω^i / (n (ζ − ω^i))`.
    function _lagrange(St memory st, Ch memory c, uint256[] calldata pi) private pure {
        uint256 zn = c.zeta;
        for (uint256 i = 1; i < st.n; i <<= 1) {
            zn = mulmod(zn, zn, R);
        }
        st.vanish = addmod(zn, R - 1, R);
        if (st.vanish == 0) revert BadProof();
        uint256 m = pi.length;
        uint256[] memory d = new uint256[](m);
        uint256[] memory pre = new uint256[](m);
        uint256 acc = 1;
        uint256 w = 1;
        for (uint256 i; i < m; ++i) {
            d[i] = mulmod(st.n, addmod(c.zeta, R - w, R), R);
            pre[i] = acc;
            acc = mulmod(acc, d[i], R);
            w = mulmod(w, st.omega, R);
        }
        // Montgomery's batch inversion: `d[i]` becomes `1 / d[i]`
        acc = _inv(acc);
        for (uint256 i = m; i > 0; --i) {
            w = mulmod(acc, pre[i - 1], R);
            acc = mulmod(acc, d[i - 1], R);
            d[i - 1] = w;
        }
        w = 1;
        for (uint256 i; i < m; ++i) {
            acc = mulmod(mulmod(st.vanish, w, R), d[i], R);
            if (i == 0) st.l1 = acc;
            st.pi = addmod(st.pi, mulmod(acc, pi[i], R), R);
            w = mulmod(w, st.omega, R);
        }
        for (uint256 k; k < st.cp; ++k) {
            st.pi = addmod(st.pi, st.e[10 + k], R);
        }
        st.alpha2 = mulmod(c.alpha, c.alpha, R);
    }

    /// `-B`, one G1MSM of 32 points plus one per column: `B = ζ [open] + u ζ ω [shifted] + [D] + v-combined openings
    /// (the columns under v^10, v^11) − eval [g]` (Jellyfish `batch_verify_opening_proofs` for one proof), every
    /// scalar negated.
    function _msmB(bytes memory m, bytes memory key, St memory st, Ch memory c, bytes calldata proof)
        private
        view
        returns (bytes memory)
    {
        _selectors(m, key, st.e);
        uint256[12] memory vp = _vPowers(c.v);
        _sigmas(m, key, st.e, c, vp);
        for (uint256 i; i < 5; ++i) {
            _ptCd(m, 18 + i, proof, P_WIRES + 128 * i, vp[1 + i]);
        }
        _ptCd(m, 23, proof, P_PERM, _permScalar(key, st, c));
        _quot(m, st, c, proof);
        _ptCd(m, 29, proof, P_OPEN, c.zeta);
        _ptCd(m, 30, proof, P_SHIFT, mulmod(mulmod(c.u, c.zeta, R), st.omega, R));
        _ptMem(m, 31, key, K_G, R - _eval(st, c, vp));
        assembly ("memory-safe") {
            for { let i := 0 } lt(i, div(mload(m), 160)) { i := add(i, 1) } {
                let p := add(add(m, 32), add(mul(i, 160), 128))
                mstore(p, mod(sub(R, mload(p)), R))
            }
        }
        return _call(_g1MsmAt(), m, 128);
    }

    /// Selectors in key order q_lc[4], q_mul[2], q_hash[4], q_o, q_c, q_ecc.
    function _selectors(bytes memory m, bytes memory key, uint256[12] memory e) private pure {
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
        for (uint256 i; i < 13; ++i) {
            _ptMem(m, i, key, K_SEL + 4 + 128 * i, qs[i]);
        }
    }

    /// sigma0..3: v^6..v^9; the last sigma: `−α β permNext Π_{i<4} (β sigma_i + γ + w_i)`.
    function _sigmas(bytes memory m, bytes memory key, uint256[12] memory e, Ch memory c, uint256[12] memory vp)
        private
        pure
    {
        for (uint256 i; i < 4; ++i) {
            _ptMem(m, 13 + i, key, K_SIG + 4 + 128 * i, vp[6 + i]);
        }
        uint256 acc = mulmod(mulmod(c.alpha, c.beta, R), e[9], R);
        for (uint256 i; i < 4; ++i) {
            acc = mulmod(acc, addmod(addmod(mulmod(c.beta, e[5 + i], R), c.gamma, R), e[i], R), R);
        }
        _ptMem(m, 17, key, K_SIG + 4 + 512, R - acc);
    }

    /// prodPerm: `α² L_0 + α Π_{i<5} (β k_i ζ + γ + w_i) + u` (the last its opening at `ζ ω`).
    function _permScalar(bytes memory key, St memory st, Ch memory c) private pure returns (uint256) {
        uint256 acc = c.alpha;
        for (uint256 i; i < 5; ++i) {
            uint256 k = uint256(_word(key, K_K + 4 + 32 * i));
            acc = mulmod(acc, addmod(addmod(mulmod(mulmod(c.beta, k, R), c.zeta, R), c.gamma, R), st.e[i], R), R);
        }
        return addmod(addmod(mulmod(st.alpha2, st.l1, R), acc, R), c.u, R);
    }

    /// The split quotient: `−Z_H(ζ) ζ^{(n+2) i}`.
    function _quot(bytes memory m, St memory st, Ch memory c, bytes calldata proof) private pure {
        uint256 zn2 = mulmod(mulmod(addmod(1, st.vanish, R), c.zeta, R), c.zeta, R);
        uint256 coeff = R - st.vanish;
        for (uint256 i; i < 5; ++i) {
            _ptCd(m, 24 + i, proof, P_QUOT + 128 * i, coeff);
            coeff = mulmod(coeff, zn2, R);
        }
    }

    /// `eval = −r0 + Σ_{i=1..5} v^i w_{i−1} + Σ_{i=6..9} v^i sigma_{i−6} + Σ_k v^{10+k} π_k + u permNext`, the
    /// linearisation's constant
    /// `r0 = PI − α² L_0 − α permNext (γ + w4) Π_{i<4} (γ + w_i + β sigma_i)`.
    function _eval(St memory st, Ch memory c, uint256[12] memory vp) private pure returns (uint256 ev) {
        uint256 acc = mulmod(mulmod(c.alpha, st.e[9], R), addmod(c.gamma, st.e[4], R), R);
        for (uint256 i; i < 4; ++i) {
            acc = mulmod(acc, addmod(addmod(c.gamma, st.e[i], R), mulmod(c.beta, st.e[5 + i], R), R), R);
        }
        uint256 r0 = addmod(addmod(st.pi, R - mulmod(st.alpha2, st.l1, R), R), R - acc, R);
        ev = R - r0;
        for (uint256 i; i < 9; ++i) {
            ev = addmod(ev, mulmod(vp[1 + i], st.e[i], R), R);
        }
        for (uint256 k; k < st.cp; ++k) {
            ev = addmod(ev, mulmod(vp[10 + k], st.e[10 + k], R), R);
        }
        ev = addmod(ev, mulmod(c.u, st.e[9], R), R);
    }

    /// `A = [open] + u [shifted]`: `u [shifted]` by a one-point G1MSM, then G1ADD (`open` is checked in `B`'s G1MSM).
    function _msmA(Ch memory c, bytes calldata proof) private view returns (bytes memory) {
        bytes memory m = new bytes(160);
        _ptCd(m, 0, proof, P_SHIFT, c.u);
        bytes memory us = _call(_g1MsmAt(), m, 128);
        bytes memory add2 = new bytes(256);
        assembly ("memory-safe") {
            calldatacopy(add(add2, 32), add(proof.offset, P_OPEN), 128)
            mcopy(add(add2, 160), add(us, 32), 128)
        }
        return _call(_g1AddAt(), add2, 128);
    }

    /// `e(A, [β]_2) · e(−B, [1]_2) == 1`.
    function _pairing(bytes memory key, bytes memory a, bytes memory negB) private view {
        bytes memory in_ = new bytes(768);
        assembly ("memory-safe") {
            let d := add(in_, 32)
            let k := add(key, 32)
            mcopy(d, add(a, 32), 128)
            mcopy(add(d, 128), add(k, K_BH), 256)
            mcopy(add(d, 384), add(negB, 32), 128)
            mcopy(add(d, 512), add(k, K_H), 256)
        }
        if (uint256(bytes32(_call(_pairingAt(), in_, 32))) != 1) revert BadProof();
    }

    // ------------------------------------------------------------------ helpers

    function _pow5(uint256 x) private pure returns (uint256) {
        uint256 x2 = mulmod(x, x, R);
        return mulmod(mulmod(x2, x2, R), x, R);
    }

    /// `x^(r−2)`, refused at 0 (a Lagrange denominator `ζ = ω^i`).
    function _inv(uint256 x) private pure returns (uint256 y) {
        if (x == 0) revert BadProof();
        assembly ("memory-safe") {
            y := 1
            for { let e := sub(R, 2) } e { e := shr(1, e) } {
                if and(e, 1) { y := mulmod(y, x, R) }
                x := mulmod(x, x, R)
            }
        }
    }

    /// A precompile call that must succeed with exactly `outLen` bytes, all gas forwarded (ZAP-0037): a failure is a
    /// refused input (`BadProof`), another length a missing precompile (`PrecompileMissing`).
    function _call(address at, bytes memory input, uint256 outLen) private view returns (bytes memory out) {
        bool ok;
        uint256 n;
        out = new bytes(outLen);
        assembly ("memory-safe") {
            ok := staticcall(gas(), at, add(input, 32), mload(input), add(out, 32), outLen)
            n := returndatasize()
        }
        if (!ok) revert BadProof();
        if (n != outLen) revert PrecompileMissing();
    }

    function _isIdentity(bytes calldata proof, uint256 o) private pure returns (bool z) {
        assembly ("memory-safe") {
            let p := add(proof.offset, o)
            z := iszero(
                or(
                    or(calldataload(p), calldataload(add(p, 32))),
                    or(calldataload(add(p, 64)), calldataload(add(p, 96)))
                )
            )
        }
    }

    function _isIdentityG1(IZetherToken.G1 calldata p) private pure returns (bool) {
        return p.x0 | p.x1 | p.y0 | p.y1 == 0;
    }

    function _word(bytes memory b, uint256 o) private pure returns (bytes32 w) {
        assembly ("memory-safe") {
            w := mload(add(add(b, 32), o))
        }
    }

    function _u32(bytes memory b, uint256 o) private pure returns (uint256) {
        return uint32(bytes4(_word(b, o)));
    }

    function _ptCd(bytes memory m, uint256 k, bytes calldata proof, uint256 off, uint256 s) private pure {
        assembly ("memory-safe") {
            let d := add(add(m, 32), mul(k, 160))
            calldatacopy(d, add(proof.offset, off), 128)
            mstore(add(d, 128), s)
        }
    }

    function _vPowers(uint256 v) private pure returns (uint256[12] memory vp) {
        vp[1] = v;
        for (uint256 i = 2; i < 12; ++i) {
            vp[i] = mulmod(vp[i - 1], v, R);
        }
    }

    /// The columns after `[g]`: `cCp_k` under `v^{10+k}` (ZAP-0038's batched opening).
    function _cols(bytes memory m, IZetherToken.G1[] calldata cCp, uint256 v) private pure {
        uint256[12] memory vp = _vPowers(v);
        for (uint256 k; k < cCp.length; ++k) {
            uint256 s = vp[10 + k];
            assembly ("memory-safe") {
                let d := add(add(m, 32), mul(add(32, k), 160))
                calldatacopy(d, add(cCp.offset, mul(k, 128)), 128)
                mstore(add(d, 128), s)
            }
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
