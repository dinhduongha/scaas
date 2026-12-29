// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {Vm} from "forge-std/Vm.sol";
import {console2} from "forge-std/Test.sol";
import {PqzCt} from "../../../src/pqz/PqzCt.sol";
import {PqzSet} from "../../../src/pqz/PqzSet.sol";
import {PqzSafety} from "../../../src/pqz/PqzSafety.sol";
import {PqzPoolStore} from "../../../src/pqz/pool/PqzPoolStore.sol";
import {PqzPoolTree} from "../../../src/pqz/pool/PqzPoolTree.sol";
import {PqzPoolStmtLib} from "../../../src/pqz/pool/PqzPoolStmtLib.sol";
import {PqzPoolHashMds} from "../../../src/pqz/pool/PqzPoolHashMds.sol";
import {PqzPoolHashP2} from "../../../src/pqz/pool/PqzPoolHashP2.sol";
import {IPqzPoolHash, PqzPoolDigest, PqzPoolDigestLib} from "../../../src/pqz/pool/PqzPoolTypes.sol";
import {PqzPoolTreeBase} from "./PqzPoolTreeBase.sol";
import {PqzPoolMerkleOpReader, Sc} from "./PqzPoolAssocTree.t.sol";

/// L2's own code on the intervals of the bounds harness (`pqz-core/nethermind/pool-evm-bounds`, PQP-0053's "The codec
/// before L2 exists"; fix-round question 2, controller call (a) + (i)): each entry returns the gas between its first and
/// its last `gasleft()` read, around the tree library's (`PqzPoolTree`), the decoder's (`PqzPoolStmtLib.unpack`) and the
/// hash library's calls, with the writes the entry makes after them (the exclusion's epoch and record). No
/// intrinsic gas, no calldata, no op price inside. Tests only. UNAUDITED.
contract PqzPoolBoundsHarness {
    function meter() external view returns (uint256 g) {
        g = gasleft();
        g -= gasleft();
    }

    // ---- set-up (not metered)

    function init(uint8 m) external {
        PqzPoolStore.Layout storage l = PqzPoolStore.layout();
        PqzPoolTree.init(l.notes, m);
        PqzPoolTree.init(l.assoc, m);
    }

    /// the record an exclusion writes exists (`depositNo < depositCount`, in the tree), as on a token
    function setDeposit(uint256 j) external {
        PqzPoolStore.Layout storage l = PqzPoolStore.layout();
        l.depositCount = uint64(j + 1);
        l.deposits[j].depositor = bytes32(uint256(1));
        l.deposits[j].status = 2;
    }

    function setNode(uint256 h, uint256 i) external {
        PqzPoolStore.layout().assocNodes[h][i] = PqzPoolDigest(1, 1);
    }

    function setNodeTo(uint256 h, uint256 i, PqzPoolDigest calldata d) external {
        PqzPoolStore.layout().assocNodes[h][i] = d;
    }

    // ---- the measured entries

    /// the note tree's insert by op 13 `APPEND`: the leaf, the frontier entry, the root, the counter
    function append(PqzPoolDigest calldata leaf, uint8 m) external returns (uint256 g) {
        g = gasleft();
        PqzPoolTree.insert(PqzPoolStore.layout().notes, leaf, m, true, _hash(m));
        g -= gasleft();
    }

    /// the stored-node association write (`poolAssocStep() = 2`)
    function pathStored(uint256 j, PqzPoolDigest calldata leaf, uint8 m) external returns (uint256 g) {
        g = gasleft();
        PqzPoolStore.Layout storage l = PqzPoolStore.layout();
        PqzPoolTree.pathWrite(l.assoc, l.assocNodes, j, leaf, m, true, _hash(m), false);
        g -= gasleft();
    }

    /// the exclusion where `poolAssocStep() = 2`: `0^8` at `j` by one `PATH`, the window restarted, the epoch, the record
    function exclusion1(uint256 j, uint8 m) external returns (uint256 g) {
        g = gasleft();
        PqzPoolStore.Layout storage l = PqzPoolStore.layout();
        PqzPoolDigest memory z;
        PqzPoolTree.pathWrite(l.assoc, l.assocNodes, j, z, m, true, _hash(m), true);
        l.assocEpoch += 1;
        l.deposits[j].excluded = true;
        g -= gasleft();
    }

    /// the exclusion where `poolAssocStep() = 1`: both `PATH` calls, the root compare, the repair, the epoch, the record
    function exclusion2(uint256 j, PqzPoolDigest calldata leaf, PqzPoolDigest[] calldata path, uint8 m)
        external
        returns (uint256 g)
    {
        g = gasleft();
        PqzPoolStore.Layout storage l = PqzPoolStore.layout();
        PqzPoolTree.excludeFrontier(l.assoc, j, leaf, path, m, true, _hash(m));
        l.assocEpoch += 1;
        l.deposits[j].excluded = true;
        g -= gasleft();
    }

    /// the packed wire codec: `u` and `legs` v fields through the token's decoder (lengths, expansion, every coefficient)
    function codec(bytes calldata u, bytes calldata v0, bytes calldata v1, uint256 legs)
        external
        view
        returns (uint256 g, bytes memory be8)
    {
        g = gasleft();
        be8 = bytes.concat(PqzPoolStmtLib.unpack(u, PqzCt.PK / 32), PqzPoolStmtLib.unpack(v0, PqzCt.V / 32));
        if (legs == 2) be8 = bytes.concat(be8, PqzPoolStmtLib.unpack(v1, PqzCt.V / 32));
        g -= gasleft();
    }

    /// one sponge by the token's hash library of matrix `m` (the label `H_6` or the association leaf `H_5`)
    function hash(uint8 m, uint8 tag, uint256[6] calldata dom, uint256[] calldata x)
        external
        view
        returns (uint256 g, uint256[8] memory out)
    {
        g = gasleft();
        out = IPqzPoolHash(_hash(m)).sponge(tag, dom, x);
        g -= gasleft();
    }

    /// what `nodeAt` pays for an unwritten node (`z_h`, a code constant) over a written one, both slots cold
    function zDelta(uint8 m) external view returns (uint256) {
        mapping(uint256 => mapping(uint256 => PqzPoolDigest)) storage nodes = PqzPoolStore.layout().assocNodes;
        uint256 g = gasleft();
        PqzPoolTree.nodeAt(nodes, m, 3, 9);
        uint256 gz = g - gasleft();
        g = gasleft();
        PqzPoolTree.nodeAt(nodes, m, 5, 1);
        uint256 gs = g - gasleft();
        return gz > gs ? gz - gs : 0;
    }

    function _hash(uint8 m) internal pure returns (address) {
        return m == 0 ? address(PqzPoolHashMds) : address(PqzPoolHashP2);
    }
}

/// one `merkle-op.json` row read in a frame of its own (the 3.4 MB file held in the test's frame runs it out of memory)
contract PqzPoolRowReader {
    Vm internal constant VM = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

    struct Row {
        string class;
        bytes input;
        string len;
        string matrix;
        string name;
        bytes output;
        string status;
    }

    function row(string calldata path, string calldata name, string calldata matrix)
        external
        view
        returns (bytes memory, bytes memory)
    {
        Row memory r = abi.decode(
            VM.parseJson(
                VM.readFile(path), string.concat("$.rows[?(@.name == '", name, "' && @.matrix == '", matrix, "')]")
            ),
            (Row)
        );
        return (r.input, r.output);
    }
}

contract PqzPoolStateProbe {
    uint256 internal a;

    function fresh() external returns (uint256 g) {
        g = gasleft();
        a = 7;
        g -= gasleft();
    }
}

/// @notice pqz-pool L2 Task 26 Step 4b (PQP-0053: "L2's build replaces the bound by its own measurement"; fix-round
///         question 2, closed by controller call (a) + (i)): the EVM-side figures of `pool-evm-bounds/bounds.json`'s
///         items measured on L2's code over the harness's own worst cases (`merkle-op.json`'s rows and scenarios, the
///         generator's `H_5` / `H_6` rows, every coefficient `q − 1`), each a regular-gas figure: the interval less the
///         meter's own cost and less the call's state gas where `gasleft()` carries it. The op's answers are replayed by
///         whole-input match (`vm.mockCall` at the precompile's address, which holds a `STOP`): an input in no row gets no
///         bytes and fails the entry's length check, so each figure is of the code that built the recorded input. The
///         figures are pinned in `test/vectors/pqz-pool-bounds/<set>/<test>.json` (`POOL_BOUNDS_WRITE=1` writes them; one
///         file per test, as forge runs the tests at once); `bounds.py l2` makes `bounds.json` from the two figure sets'
///         files. UNAUDITED.
contract PqzPoolBoundsTest is PqzPoolTreeBase {
    uint256 internal constant A = S + 136; // Layout.assoc
    string[2] internal M = ["mds", "p2"];

    PqzPoolMerkleOpReader internal rd;
    PqzPoolRowReader internal rr;
    uint256 internal meterCost;
    bool internal stateInInterval;

    struct Fig {
        uint256 measured;
        uint256 allowance;
        uint256 state;
        string worst;
    }

    modifier pool() {
        if (!PqzSet.HAS_POOL) return;
        rd = new PqzPoolMerkleOpReader(_opFile());
        rr = new PqzPoolRowReader();
        vm.etch(PqzSafety.PQZ, hex"00");
        _probeState();
        _;
    }

    // ------------------------------------------------------------------ helpers

    function _opFile() internal view returns (string memory) {
        return string.concat(vm.projectRoot(), "/../vectors/pqz-pool/", _set(), "/merkle-op.json");
    }

    function _new(uint8 m) internal returns (PqzPoolBoundsHarness t) {
        t = new PqzPoolBoundsHarness();
        t.init(m);
    }

    function _put(address t, uint256 slot, uint256 v) internal {
        vm.store(t, bytes32(slot), bytes32(v));
    }

    function _row(Sc memory p, string memory name) internal pure returns (bytes memory, bytes memory) {
        for (uint256 i; i < p.rows.length; ++i) {
            if (keccak256(bytes(p.rows[i].name)) == keccak256(bytes(name))) return (p.rows[i].input, p.rows[i].output);
        }
        revert("no such call");
    }

    function _p(uint8 m, uint256 k) internal view returns (Sc memory p) {
        p = rd.scenario(m * 8 + k);
        assertEq(p.matrix, M[m], "the scenario's matrix");
    }

    function _regular(uint256 g, PqzPoolBoundsHarness t, Vm.Gas memory x) internal returns (uint256) {
        if (meterCost == 0) meterCost = t.meter();
        return g - meterCost - (stateInInterval ? uint256(int256(x.gasStateUsed)) : 0);
    }

    function _keep(Fig memory f, uint256 g, PqzPoolBoundsHarness t, string memory worst) internal {
        Vm.Gas memory x = vm.lastFrameGas();
        uint256 r = _regular(g, t, x);
        if (r > f.measured) {
            f.measured = r;
            f.state = uint256(int256(x.gasStateUsed));
            f.worst = worst;
        }
    }

    /// whether `gasleft()` carries the state gas a fresh `SSTORE` draws (EIP-8037), as the harness's probe
    function _probeState() internal {
        PqzPoolStateProbe p = new PqzPoolStateProbe();
        uint256 g = p.fresh();
        uint256 st = uint256(int256(vm.lastFrameGas().gasStateUsed));
        assertGt(st, 0, "a fresh SSTORE draws state gas");
        stateInInterval = g > st;
    }

    function _fillPath(PqzPoolBoundsHarness t, uint256 j) internal {
        for (uint256 h; h <= 32; ++h) {
            t.setNode(h, j >> h);
        }
    }

    /// the stored-node start of a `PATH` row, as the harness's: each sibling of the input that is not `z_h` stored at its
    /// place (`nodeAt` then builds the recorded input), every node of the written path left unwritten (fresh)
    function _storedStart(uint8 m, bytes memory input) internal returns (PqzPoolBoundsHarness t, uint256 sibs) {
        t = _new(m);
        uint256 j = _index(input);
        for (uint256 h; h < 32; ++h) {
            PqzPoolDigest memory s = _at(input, 96 + 64 * h);
            PqzPoolDigest memory z = PqzPoolTree.zero(m, h);
            if (s.w0 != z.w0 || s.w1 != z.w1) {
                t.setNodeTo(h, (j >> h) ^ 1, s);
                ++sibs;
            }
        }
    }

    /// the frontier scenario `k`'s start, as the harness's: `nextIndex = next`, the stored root (the first `PATH` answer's
    /// last node) alone in the ring, a non-zero frontier entry at each set bit of `next` (the exclusion reads none of them;
    /// its repair overwrites one)
    function _frontierStart(uint8 m, uint256 k, bytes memory out1) internal returns (PqzPoolBoundsHarness t) {
        t = _new(m);
        uint256 next = _p(m, k).next;
        PqzPoolDigest memory r = _at(out1, 64 * 31);
        _put(address(t), A, next | (uint256(1) << 128));
        _put(address(t), A + 65, r.w0);
        _put(address(t), A + 66, r.w1);
        for (uint256 i; i < 32; ++i) {
            if ((next >> i) & 1 == 1) {
                _put(address(t), A + 1 + 2 * i, 1);
                _put(address(t), A + 2 + 2 * i, 1);
            }
        }
    }

    // ------------------------------------------------------------------ the codec

    function _top(uint256 count) internal pure returns (bytes memory b) {
        b = new bytes(8 * count);
        uint256 x = PqzSet.Q - 1;
        for (uint256 i; i < count; ++i) {
            assembly ("memory-safe") {
                let p := add(add(b, 32), mul(8, i))
                mstore(p, or(shl(192, x), and(mload(p), sub(shl(192, 1), 1))))
            }
        }
    }

    function _codecFigs() internal returns (Fig memory c1, Fig memory c2) {
        PqzPoolBoundsHarness t = _new(0);
        bytes memory bu = _top(PqzCt.PK / 8);
        bytes memory bv = _top(PqzCt.V / 8);
        bytes memory pu = PqzCt.packMem(bu);
        bytes memory pv = PqzCt.packMem(bv);
        for (uint256 legs = 1; legs <= 2; ++legs) {
            (uint256 g, bytes memory be8) = t.codec(pu, pv, legs == 2 ? pv : bytes(""), legs);
            uint256 r = _regular(g, t, vm.lastFrameGas());
            assertEq(be8, legs == 2 ? bytes.concat(bu, bv, bv) : bytes.concat(bu, bv), "the expansion");
            Fig memory f = Fig(
                r,
                0,
                0,
                string.concat("every coefficient q - 1, ", vm.toString(legs), " v leg(s), PqzPoolStmtLib.unpack")
            );
            if (legs == 1) c1 = f;
            else c2 = f;
        }
    }

    // ------------------------------------------------------------------ the hash

    /// the dearer of the generator's `H_5` and `H_6` rows, each checked against its output
    function _hashFig(uint8 m) internal returns (Fig memory f) {
        PqzPoolBoundsHarness t = _new(m);
        string memory j = _hashJson(m);
        for (uint256 i;; ++i) {
            string memory r = string.concat(".sponge[", vm.toString(i), "]");
            if (!vm.keyExistsJson(j, r)) break;
            uint256 tag = vm.parseJsonUint(j, string.concat(r, ".tag"));
            if (tag == 5 || tag == 6) _hashRow(f, t, m, j, r, uint8(tag));
        }
        assertGt(f.measured, 0, "an H_5 or H_6 row");
    }

    /// one generator row through the library, its output checked, its figure kept
    function _hashRow(Fig memory f, PqzPoolBoundsHarness t, uint8 m, string memory j, string memory r, uint8 tag)
        internal
    {
        uint256[] memory d = vm.parseJsonUintArray(j, string.concat(r, ".dom"));
        uint256[6] memory dom;
        for (uint256 k; k < 6; ++k) {
            dom[k] = d[k];
        }
        (uint256 g, uint256[8] memory out) = t.hash(m, tag, dom, vm.parseJsonUintArray(j, string.concat(r, ".input")));
        uint256[] memory want = vm.parseJsonUintArray(j, string.concat(r, ".output"));
        for (uint256 k; k < 8; ++k) {
            assertEq(out[k], want[k], "the generator's row");
        }
        _keep(f, g, t, string.concat(M[m], " H_", vm.toString(tag), "'s generator row"));
    }

    // ------------------------------------------------------------------ the figures

    function _appendFig(Fig memory fa, uint8 m) internal {
        string[3] memory ap = ["append-seq-0", "append-31", "append-terminal-4294967295"];
        for (uint256 a; a < 3; ++a) {
            for (uint256 stale; stale < 2; ++stale) {
                PqzPoolBoundsHarness t = _new(m);
                (bytes memory inp, bytes memory out) = rr.row(_opFile(), ap[a], M[m]);
                _startFromInput(address(t), inp);
                if (stale == 1) {
                    _put(address(t), RING + 2, 1); // roots[1], where the next root goes
                    _put(address(t), RING + 3, 1);
                }
                vm.mockCall(PqzSafety.PQZ, inp, out);
                uint256 g = t.append(_at(inp, 32), m);
                _eq(_ringRoot1(address(t)), _at(out, 0), "the root stored");
                _keep(
                    fa,
                    g,
                    t,
                    string.concat(M[m], " ", ap[a], stale == 1 ? ", ring slot overwritten" : ", ring slot fresh")
                );
                vm.clearMockedCalls();
            }
        }
    }

    function _ringRoot1(address t) internal view returns (PqzPoolDigest memory d) {
        (d.w0, d.w1) = (uint256(vm.load(t, bytes32(RING + 2))), uint256(vm.load(t, bytes32(RING + 3))));
    }

    function _storedFig(Fig memory f, uint8 m, uint256 k, bool exclusion) internal returns (uint256 sibs) {
        for (uint256 stale; stale < 2; ++stale) {
            Sc memory p = _p(m, k);
            (bytes memory inp, bytes memory out) = _row(p, p.calls[0]);
            PqzPoolBoundsHarness t;
            (t, sibs) = _storedStart(m, inp);
            uint256 j = _index(inp);
            t.setDeposit(j);
            if (stale == 1) _fillPath(t, j);
            vm.mockCall(PqzSafety.PQZ, inp, out);
            uint256 g = exclusion ? t.exclusion1(j, m) : t.pathStored(j, _at(inp, 32), m);
            _keep(
                f,
                g,
                t,
                string.concat(M[m], " ", p.name, ".0", stale == 1 ? ", path slots overwritten" : ", path slots fresh")
            );
            vm.clearMockedCalls();
        }
    }

    function _frontierFig(Fig memory f, uint8 m, uint256 k) internal {
        Sc memory p = _p(m, k);
        (bytes memory i1, bytes memory o1) = _row(p, p.calls[0]);
        (bytes memory i2, bytes memory o2) = _row(p, p.calls[1]);
        PqzPoolBoundsHarness t = _frontierStart(m, k, o1);
        uint256 j = p.exclude[0];
        t.setDeposit(j);
        PqzPoolDigest[] memory path = new PqzPoolDigest[](32);
        for (uint256 i; i < 32; ++i) {
            path[i] = _at(i1, 96 + 64 * i);
        }
        vm.mockCall(PqzSafety.PQZ, i1, o1);
        vm.mockCall(PqzSafety.PQZ, i2, o2);
        uint256 g = t.exclusion2(j, _at(i1, 32), path, m);
        _keep(f, g, t, string.concat(M[m], " ", p.name, ".0"));
        vm.clearMockedCalls();
    }

    /// what `nodeAt` adds for an empty subtree over a stored node, the larger of the matrices
    function _zc() internal returns (uint256 zc) {
        for (uint8 m; m < 2; ++m) {
            PqzPoolBoundsHarness z = _new(m);
            z.setNode(5, 1);
            uint256 d = z.zDelta(m);
            if (d > zc) zc = d;
        }
    }

    function _file(string memory test) internal view returns (string memory) {
        return string.concat(vm.projectRoot(), "/test/vectors/pqz-pool-bounds/", _set(), "/", test, ".json");
    }

    /// the figures of one test pinned in its own file (`POOL_BOUNDS_WRITE=1` writes it): bound, measured, allowance,
    /// state and the worst case of each item
    function _pin(string memory test, string[] memory items, Fig[] memory f) internal {
        string memory path = _file(test);
        bool write = vm.envOr("POOL_BOUNDS_WRITE", false);
        string memory pin = write ? "" : vm.readFile(path);
        string memory o;
        for (uint256 i; i < items.length; ++i) {
            console2.log(items[i], f[i].measured + f[i].allowance, f[i].worst);
            if (write) {
                string memory k = string.concat(test, "-", items[i]);
                vm.serializeUint(k, "bound", f[i].measured + f[i].allowance);
                vm.serializeUint(k, "measured", f[i].measured);
                vm.serializeUint(k, "allowance", f[i].allowance);
                vm.serializeUint(k, "state", f[i].state);
                o = vm.serializeString(test, items[i], vm.serializeString(k, "worst", f[i].worst));
                continue;
            }
            string memory k = string.concat(".", items[i], ".");
            assertEq(f[i].measured + f[i].allowance, vm.parseJsonUint(pin, string.concat(k, "bound")), items[i]);
            assertEq(f[i].measured, vm.parseJsonUint(pin, string.concat(k, "measured")), items[i]);
            assertEq(f[i].allowance, vm.parseJsonUint(pin, string.concat(k, "allowance")), items[i]);
            assertEq(f[i].state, vm.parseJsonUint(pin, string.concat(k, "state")), items[i]);
            assertEq(f[i].worst, vm.parseJsonString(pin, string.concat(k, "worst")), items[i]);
        }
        if (write) {
            vm.serializeString(test, "set", _set());
            vm.serializeUint(test, "meterCost", meterCost);
            vm.writeJson(vm.serializeBool(test, "stateInInterval", stateInInterval), path);
        }
    }

    function _one(string memory item, Fig memory f) internal pure returns (string[] memory i, Fig[] memory g) {
        i = new string[](1);
        g = new Fig[](1);
        (i[0], g[0]) = (item, f);
    }

    /// `append`: index 0, `2^31 − 1` and `2^32 − 1`, the ring's slot fresh and overwritten, both matrices
    function test_bounds_append() public pool {
        Fig memory f;
        for (uint8 m; m < 2; ++m) {
            _appendFig(f, m);
        }
        (string[] memory i, Fig[] memory g) = _one("append", f);
        _pin("append", i, g);
    }

    /// `pathStored`: `stored-deposits-ascending`'s first write, its path slots fresh and overwritten, both matrices, plus
    /// the allowance for each stored sibling of the call read as an empty subtree instead
    function test_bounds_pathStored() public pool {
        Fig memory f;
        uint256 s;
        for (uint8 m; m < 2; ++m) {
            uint256 x = _storedFig(f, m, 0, false);
            if (x > s) s = x;
        }
        f.allowance = _zc() * s;
        (string[] memory i, Fig[] memory g) = _one("pathStored", f);
        _pin("pathStored", i, g);
    }

    /// `exclusion1`: `stored-exclusion`'s write of `0^8`, fresh and overwritten, both matrices, plus the allowance
    function test_bounds_exclusion1() public pool {
        Fig memory f;
        uint256 s;
        for (uint8 m; m < 2; ++m) {
            uint256 x = _storedFig(f, m, 2, true);
            if (x > s) s = x;
        }
        f.allowance = _zc() * s;
        (string[] memory i, Fig[] memory g) = _one("exclusion1", f);
        _pin("exclusion1", i, g);
    }

    /// `exclusion2`: each frontier scenario's first exclusion (`h` = 0, 16, 31, 3 and 32), both matrices
    function test_bounds_exclusion2() public pool {
        Fig memory f;
        for (uint8 m; m < 2; ++m) {
            for (uint256 k = 3; k < 8; ++k) {
                _frontierFig(f, m, k);
            }
        }
        (string[] memory i, Fig[] memory g) = _one("exclusion2", f);
        _pin("exclusion2", i, g);
    }

    /// `codec1`, `codec2`, `hashMds`, `hashP2`
    function test_bounds_codecAndHash() public pool {
        string[] memory i = new string[](4);
        Fig[] memory g = new Fig[](4);
        (i[0], i[1], i[2], i[3]) = ("codec1", "codec2", "hashMds", "hashP2");
        (g[0], g[1]) = _codecFigs();
        g[2] = _hashFig(0);
        g[3] = _hashFig(1);
        _pin("codecAndHash", i, g);
    }

    /// Every bound is measured on L2's code: a recorded input the code does not build gets no answer and fails, so each
    /// figure is of a call that met its row (the control: the same append with a changed leaf is refused).
    function test_bounds_rowMissFails() public pool {
        PqzPoolBoundsHarness t = _new(0);
        (bytes memory inp, bytes memory out) = rr.row(_opFile(), "append-31", "mds");
        _startFromInput(address(t), inp);
        vm.mockCall(PqzSafety.PQZ, inp, out);
        PqzPoolDigest memory x = _at(inp, 32);
        PqzPoolDigest memory leaf = PqzPoolDigest(x.w1, x.w0);
        assertTrue(x.w0 != x.w1, "a changed leaf");
        vm.expectRevert(PqzPoolTree.PoolMerkleHashFailed.selector);
        t.append(leaf, 0);
        t.append(x, 0);
    }
}
