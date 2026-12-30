// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {Vm} from "forge-std/Vm.sol";
import {PqzSafety} from "../../../src/pqz/PqzSafety.sol";
import {PqzSet} from "../../../src/pqz/PqzSet.sol";
import {SSTORE2} from "../../../src/common/SSTORE2.sol";

/// @notice The forge stand-in of the PQZ precompile for the pool (plan controller call 4), etched at `PqzSafety.PQZ`.
///         Op 13 is **replayed, never recomputed** (PQP-0007, PQP-0119): a call's whole input is matched against a
///         loaded row (`merkle-op.json`, or the op 13 calls `entries.json` records) and that row's bytes come back. A
///         configured negative replaces the answer to one input (one call position): a failed call, the 32-byte zero
///         word, or a result of another length. **A miss fails the test**, twice over: it sets forge's `failed` flag,
///         and it answers with a poison result of the call position's own length (every byte `0xff`, never a field
///         word), so the token cannot read it as its refusal (`PoolMerkleHashFailed()`) and a test expecting that revert
///         is not met even where the flag is rolled back with a reverted frame. Op 15 answers `setPoolSelftest`'s word
///         after burning its price (Task 6). The proof ops 8–12 and 14 (Task 9), and op 1 (step 1's own call, where no mock
///         answers it first: Task 26's pins), answer `…01` only for an input whose `keccak256` is in the accept set
///         (`accept`; the fixture fills it from `entries.json`) and `…00` for any other, a configured negative first (as op
///         13's, and 4: the word `negLen`). Priced (`setPrices`, Task 26), every call burns the chain's charge for its
///         input, its own work inside it (below). UNAUDITED.
contract PqzPoolPrecompile {
    Vm private constant VM = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

    /// keccak256(input) => the answer's bytes as code (`SSTORE2`; address 0: no row). Code, not storage: a 2,048-byte
    /// PATH answer read from cold storage (65 slots) would cost more than the call's price (Task 26's priced mode).
    mapping(bytes32 => address) internal rows;
    /// keccak256(input) => the configured negative: 1 a failed call, 2 the zero word, 3 `negLen` bytes of zeros, 4 (a
    /// proof op) the word `negLen`
    mapping(bytes32 => uint256) internal negKind;
    mapping(bytes32 => uint256) internal negLen;

    function loadRow(bytes calldata input, bytes calldata answer) external {
        rows[keccak256(input)] = SSTORE2.write(answer);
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

    fallback(bytes calldata input) external returns (bytes memory out) {
        uint256 g0 = gasleft();
        bool first = priced && _firstCall();
        if (input.length > 0 && uint8(input[0]) == 15) {
            out = _op15(input);
        } else if (priced && keccak256(input) == keccak256(hex"0600000000")) {
            out = abi.encode(PqzSafety.SELFTEST);
        } else if (input.length > 0 && _proofOp(uint8(input[0]))) {
            out = _proof(input);
        } else {
            require(input.length > 0 && uint8(input[0]) == 13, "PqzPoolPrecompile: no such op here");
            out = _op13(input);
        }
        if (priced) _burn(g0, _charge(input), first);
    }

    // ------------------------------------------------------------------ the chain's price (Task 26, controller call 4)

    /// Set by `setPrices`: every call then burns what the plugin charges for its input (`PqzPrecompile.Gas`): op 6
    /// `selftestGas`, op 15 `poolSelftestGas`, op 13 the one price its mode and matrix select with no length term
    /// (PQP-0054), any other op its `(op, stmtLen, id)` row (or the schedule's smallest, a miss) `+ 3 · ⌈len / 32⌉`
    /// (CTR-PQZ-0011); less 2,900 on the transaction's first call of this address (a cold account here, a warm precompile
    /// on chain). The stand-in's own work (the lookup, the row read, the answer) is inside the burn, measured from the
    /// call's first instruction: a pin holds the chain's charge and no lookup; a call whose work alone exceeds its charge
    /// fails the test (forge's `failed` flag). Unpriced (the default), nothing is burnt but op 15's `setPoolSelftest`.
    bool internal priced;
    /// keccak256(op ‖ be4(stmtLen) ‖ id) => the row's gas + 1 (0: no row)
    mapping(bytes32 => uint256) internal rowGas;
    /// APPEND mds, APPEND p2, PATH mds, PATH p2 (index `2 · mode + matrix`, the plugin's `MerklePrices`)
    uint256[4] internal merkleGas;
    uint256 internal selftestGas;
    uint256 internal poolSelftestGas;
    uint256 internal minGas;
    /// the transaction's first call: this address is cold once (2,900 above the warm precompile, as `RowBurner`)
    uint256 internal constant COLD = 2_900;
    address internal constant FIRST = address(uint160(uint256(keccak256("pqz-pool stand-in: the first call"))));

    function setRow(uint8 op, bytes32 id, uint32 stmtLen, uint256 gas) external {
        rowGas[keccak256(abi.encodePacked(op, stmtLen, id))] = gas + 1;
        if (minGas == 0 || gas < minGas) minGas = gas;
    }

    function setPrices(uint256[4] calldata merkle, uint256 selftest, uint256 poolSelftest) external {
        (merkleGas, selftestGas, poolSelftestGas, priced) = (merkle, selftest, poolSelftest, true);
    }

    /// The plugin's charge for `input` (`PqzPrecompile.Gas` under a schedule with the complete pool row set).
    function chargeOf(bytes calldata input) external view returns (uint256) {
        return _charge(input);
    }

    function _charge(bytes calldata input) internal view returns (uint256) {
        uint8 op = input.length > 0 ? uint8(input[0]) : 0;
        if (op == 6) return selftestGas;
        if (op == 15) return poolSelftestGas;
        if (op == 13 && input.length >= 3 && uint8(input[1]) <= 1 && uint8(input[2]) <= 1) {
            return merkleGas[2 * uint8(input[2]) + uint8(input[1])];
        }
        uint256 r;
        if (input.length >= 69) {
            r = rowGas[keccak256(abi.encodePacked(op, bytes4(input[1:5]), bytes32(input[37:69])))];
        }
        return (r == 0 ? minGas : r - 1) + 3 * ((input.length + 31) / 32);
    }

    /// Whether this is the transaction's first call of the stand-in: `FIRST` is touched by this stand-in only, so it is
    /// cold exactly once per transaction (a reverted frame forgets it, as it forgets this address's warmth).
    function _firstCall() internal view returns (bool) {
        uint256 g = gasleft();
        address f = FIRST;
        uint256 size;
        assembly ("memory-safe") { size := extcodesize(f) }
        // `size` is read into the result: an unused `extcodesize` is an expression the optimizer drops
        return g - gasleft() + size > 1_000;
    }

    function _burn(uint256 g0, uint256 charge, bool first) internal {
        if (first) charge -= COLD;
        if (g0 - gasleft() > charge) {
            VM.store(address(VM), bytes32("failed"), bytes32(uint256(1)));
            return;
        }
        while (g0 - gasleft() < charge) {}
    }

    function _op15(bytes calldata input) internal returns (bytes memory) {
        if (!poolSet || keccak256(input) != keccak256(hex"0f00000000")) {
            VM.store(address(VM), bytes32("failed"), bytes32(uint256(1)));
            revert("PqzPoolPrecompile: op 15 not configured or not its input");
        }
        uint256 g = gasleft();
        while (!priced && g - gasleft() < poolPrice) {}
        return abi.encode(poolWord);
    }

    function _proofOp(uint8 op) internal pure returns (bool) {
        return op == 1 || (op >= 8 && op <= 12) || op == 14;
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
        address row = rows[k];
        if (row == address(0)) {
            VM.store(address(VM), bytes32("failed"), bytes32(uint256(1)));
            return _poison(input);
        }
        return SSTORE2.read(row);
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

    /// The stand-in priced as the chain charges at this build's set (Task 26, controller call 4): ops 1–5 and op 6 from the
    /// set's schedule of the token's own ops (`chain/engine-pqz.json`'s last schedule at the design set, the calibrated
    /// rows; `chain/engine-pqz-provisional-<n>.json` at the others), the pool's rows, op 15 and op 13's four prices from
    /// the calibrated pool schedule of the set (`runs/2026-12-13-t13-pool-<set>-engine-pqz.json`, the record Task 0
    /// read; at the design set equal to `engine-pqz.json`'s pool rows). Op 7's rows (keyed by legs) are not loaded: no
    /// pool entry makes op 7.
    function _priceStandIn(PqzPoolPrecompile s) internal {
        string memory nm = PqzSet.NAME;
        string memory base = keccak256(bytes(nm)) == keccak256("n2304-kmax4096")
            ? "../../pqz-core/nethermind/chain/engine-pqz.json"
            : string.concat("../../pqz-core/nethermind/chain/engine-pqz-provisional-", VM.split(nm, "-")[0], ".json");
        string memory b = VM.readFile(base);
        uint256 last;
        while (VM.keyExistsJson(b, string.concat(".schedules[", VM.toString(last + 1), "]"))) ++last;
        string memory sb = string.concat(".schedules[", VM.toString(last), "]");
        _rows(s, b, sb, 8);
        string memory p =
            VM.readFile(string.concat("../../pqz-core/nethermind/runs/2026-12-13-t13-pool-", nm, "-engine-pqz.json"));
        _rows(s, p, ".schedules[0]", 16);
        s.setPrices(
            [
                VM.parseJsonUint(p, ".schedules[0].poolAppendMdsGas"),
                VM.parseJsonUint(p, ".schedules[0].poolAppendP2Gas"),
                VM.parseJsonUint(p, ".schedules[0].poolPathMdsGas"),
                VM.parseJsonUint(p, ".schedules[0].poolPathP2Gas")
            ],
            VM.parseJsonUint(b, string.concat(sb, ".selftestGas")),
            VM.parseJsonUint(p, ".schedules[0].poolSelftestGas")
        );
    }

    /// keccak256(op ‖ be4(stmtLen) ‖ id) of every row `_priceStandIn` loaded: the test's own copy, so a check that a proof
    /// call hit its row reads no stand-in code (the stand-in's burn is pinned to the gas; the Fable review's D-2)
    mapping(bytes32 => bool) internal scheduled;

    /// Whether proof-op input `input` (op ‖ be4(stmtLen) ‖ statement ‖ proof, the id at statement offset 32) has a row of
    /// the loaded schedule. The stand-in charges a miss the schedule's smallest price and answers its accept set; the
    /// plugin answers the zero word.
    function _scheduled(bytes memory input) internal view returns (bool) {
        if (input.length < 69) return false;
        bytes4 len;
        bytes32 id;
        assembly ("memory-safe") {
            len := mload(add(input, 33))
            id := mload(add(input, 69))
        }
        return scheduled[keccak256(abi.encodePacked(uint8(input[0]), len, id))];
    }

    /// The rows of schedule `sch` of `j` whose op is below `below`, op 7 left out.
    function _rows(PqzPoolPrecompile s, string memory j, string memory sch, uint8 below) internal {
        for (uint256 i;; ++i) {
            string memory r = string.concat(sch, ".pqz[", VM.toString(i), "]");
            if (!VM.keyExistsJson(j, r)) break;
            uint8 op = uint8(VM.parseJsonUint(j, string.concat(r, ".op")));
            if (op == 7 || op >= below) continue;
            bytes32 id = VM.parseJsonBytes32(j, string.concat(r, ".id"));
            uint32 len = uint32(VM.parseJsonUint(j, string.concat(r, ".stmtLen")));
            uint256 gas = VM.parseJsonUint(j, string.concat(r, ".gas"));
            // Under `isolate` each call raises its sender's nonce, so one more row here moves the address of every contract the
            // test then creates, and with it the pinned figures (calldata bytes, a token's own creation), no code changed.
            // The second auditor's op 5 row therefore has a sender of its own; a further row below op 8 needs the same.
            if (id == PqzSet.PQZL_AUD2_ID) VM.prank(address(s));
            s.setRow(op, id, len, gas);
            scheduled[keccak256(abi.encodePacked(op, len, id))] = true;
        }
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
