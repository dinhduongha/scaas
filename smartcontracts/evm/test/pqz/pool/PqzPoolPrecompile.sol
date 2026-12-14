// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {Vm} from "forge-std/Vm.sol";
import {PqzSafety} from "../../../src/pqz/PqzSafety.sol";

/// @notice The forge stand-in of the PQZ precompile for the pool (plan controller call 4), etched at `PqzSafety.PQZ`.
///         Op 13 is **replayed, never recomputed** (PQP-0007, PQP-0119): a call's whole input is matched against a
///         loaded row (`merkle-op.json`, or the op 13 calls `entries.json` records) and that row's bytes come back. A
///         configured negative replaces the answer to one input (one call position): a failed call, the 32-byte zero
///         word, or a result of another length. **A miss fails the test**, twice over: it sets forge's `failed` flag,
///         and it answers with a poison result of the call position's own length (every byte `0xff`, never a field
///         word), so the token cannot read it as its refusal (`PoolMerkleHashFailed()`) and a test expecting that revert
///         is not met even where the flag is rolled back with a reverted frame. The chain's price is Task 26's; op 15 answers
///         `setPoolSelftest`'s word after burning its price (Task 6). The proof ops 8–12 and 14 (Task 9) answer `…01` only
///         for an input whose `keccak256` is in the accept set (`accept`; the fixture fills it from `entries.json`) and
///         `…00` for any other, a configured negative first (as op 13's, and 4: the word `negLen`). UNAUDITED.
contract PqzPoolPrecompile {
    Vm private constant VM = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

    /// keccak256(input) => 1 ‖ the answer's bytes (the leading byte tells a loaded row from none)
    mapping(bytes32 => bytes) internal rows;
    /// keccak256(input) => the configured negative: 1 a failed call, 2 the zero word, 3 `negLen` bytes of zeros, 4 (a
    /// proof op) the word `negLen`
    mapping(bytes32 => uint256) internal negKind;
    mapping(bytes32 => uint256) internal negLen;

    function loadRow(bytes calldata input, bytes calldata answer) external {
        rows[keccak256(input)] = bytes.concat(hex"01", answer);
    }

    function unloadRow(bytes calldata input) external {
        delete rows[keccak256(input)];
    }

    /// the proof ops' accept set (ops 8–12, 14), keyed by the whole input's keccak256
    mapping(bytes32 => bool) internal accepted;

    function accept(bytes calldata input) external {
        accepted[keccak256(input)] = true;
    }

    function setNegative(bytes calldata input, uint256 kind, uint256 len) external {
        (negKind[keccak256(input)], negLen[keccak256(input)]) = (kind, len);
    }

    /// op 15 (PQP-0051): the word it answers and the gas it burns first (the chain's price, Task 26's; any figure here).
    /// Until set, an op 15 call is a miss: the failed flag, then a failed call.
    bytes32 internal poolWord;
    uint256 internal poolPrice;
    bool internal poolSet;

    function setPoolSelftest(bytes32 word, uint256 price) external {
        (poolWord, poolPrice, poolSet) = (word, price, true);
    }

    fallback(bytes calldata input) external returns (bytes memory) {
        if (input.length > 0 && uint8(input[0]) == 15) return _op15(input);
        if (input.length > 0 && _proofOp(uint8(input[0]))) return _proof(input);
        require(input.length > 0 && uint8(input[0]) == 13, "PqzPoolPrecompile: no such op here");
        return _op13(input);
    }

    function _op15(bytes calldata input) internal returns (bytes memory) {
        if (!poolSet || keccak256(input) != keccak256(hex"0f00000000")) {
            VM.store(address(VM), bytes32("failed"), bytes32(uint256(1)));
            revert("PqzPoolPrecompile: op 15 not configured or not its input");
        }
        uint256 g = gasleft();
        while (g - gasleft() < poolPrice) {}
        return abi.encode(poolWord);
    }

    function _proofOp(uint8 op) internal pure returns (bool) {
        return (op >= 8 && op <= 12) || op == 14;
    }

    function _proof(bytes calldata input) internal view returns (bytes memory) {
        bytes32 k = keccak256(input);
        uint256 neg = negKind[k];
        if (neg == 1) revert("PqzPoolPrecompile: the configured failed call");
        if (neg == 2) return new bytes(32);
        if (neg == 3) return new bytes(negLen[k]);
        if (neg == 4) return abi.encode(negLen[k]);
        return abi.encode(accepted[k] ? uint256(1) : 0);
    }

    function _op13(bytes calldata input) internal returns (bytes memory) {
        bytes32 k = keccak256(input);
        uint256 neg = negKind[k];
        if (neg == 1) revert("PqzPoolPrecompile: the configured failed call");
        if (neg == 2) return new bytes(32);
        if (neg == 3) return new bytes(negLen[k]);
        bytes memory row = rows[k];
        if (row.length == 0) {
            VM.store(address(VM), bytes32("failed"), bytes32(uint256(1)));
            return _poison(input);
        }
        bytes memory out = new bytes(row.length - 1);
        for (uint256 i; i < out.length; ++i) {
            out[i] = row[i + 1];
        }
        return out;
    }

    /// a miss: a result of the position's length, every byte 0xff (lanes ≥ q: never a hash the op returns)
    function _poison(bytes calldata input) internal pure returns (bytes memory b) {
        uint256 len = 128;
        if (input.length >= 32 && uint8(input[2]) == 1) len = 2048;
        else if (input.length >= 32 && uint32(bytes4(input[28:32])) == type(uint32).max) len = 64;
        b = new bytes(len);
        for (uint256 i; i < len; ++i) {
            b[i] = 0xff;
        }
    }
}

/// @notice Etches the stand-in at the precompile's address and loads op 13's rows from `merkle-op.json`.
abstract contract PqzPoolPrecompileKit {
    Vm private constant VM = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

    /// a `merkle-op.json` row (forge reads its `0x` fields as bytes; the keys in alphabetical order)
    struct MerkleRow {
        string class;
        bytes input;
        string len;
        string matrix;
        string name;
        bytes output;
        string status;
    }

    function _standIn() internal returns (PqzPoolPrecompile s) {
        s = new PqzPoolPrecompile();
        VM.etch(PqzSafety.PQZ, address(s).code);
        s = PqzPoolPrecompile(PqzSafety.PQZ);
    }

    function _merkleRows(string memory set, string memory class, string memory matrix)
        internal
        view
        returns (MerkleRow[] memory r)
    {
        string memory j = VM.readFile(string.concat(VM.projectRoot(), "/../vectors/pqz-pool/", set, "/merkle-op.json"));
        r = abi.decode(
            VM.parseJson(j, string.concat("$.rows[?(@.class == '", class, "' && @.matrix == '", matrix, "')]")),
            (MerkleRow[])
        );
    }

    /// the one row of `name` and `matrix` (forge returns a lone match as the object, not an array of one)
    function _merkleRow(string memory set, string memory name, string memory matrix)
        internal
        view
        returns (MerkleRow memory)
    {
        string memory j = VM.readFile(string.concat(VM.projectRoot(), "/../vectors/pqz-pool/", set, "/merkle-op.json"));
        return abi.decode(
            VM.parseJson(j, string.concat("$.rows[?(@.name == '", name, "' && @.matrix == '", matrix, "')]")),
            (MerkleRow)
        );
    }

    function _load(PqzPoolPrecompile s, MerkleRow[] memory r) internal {
        _load(s, r, r.length);
    }

    /// the first `n` rows only (a test that reads a few: loading is the stand-in's cost, not the tree's)
    function _load(PqzPoolPrecompile s, MerkleRow[] memory r, uint256 n) internal {
        for (uint256 i; i < n; ++i) {
            s.loadRow(r[i].input, r[i].output);
        }
    }
}
