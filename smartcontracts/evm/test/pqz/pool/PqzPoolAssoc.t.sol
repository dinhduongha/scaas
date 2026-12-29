// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {Vm, VmSafe} from "forge-std/Vm.sol";
import {PqzSafety} from "../../../src/pqz/PqzSafety.sol";
import {IPqzToken} from "../../../src/pqz/IPqzToken.sol";
import {IPqzPool} from "../../../src/pqz/pool/IPqzPool.sol";
import {
    IPqzPoolHash,
    PqzPoolDelivery,
    PqzPoolDigest,
    PqzPoolDigestLib,
    PqzPoolPublicDeposit,
    PqzPoolWithdraw
} from "../../../src/pqz/pool/PqzPoolTypes.sol";
import {EnvKit} from "../../helpers/EnvKit.sol";
import {noVerdict} from "../helpers/PqzVerdicts.sol";
import {PqzPoolRagequitBase} from "./PqzPoolRagequit.t.sol";
import {PqzPoolAssocKit} from "./PqzPoolAssocKit.sol";

/// @notice pqz-pool L2 Task 18's token helpers: `CHAIN_DERIVED` kind-12 tokens (`OFFCHAIN`: the Solidity tree; Cauchy where
///         `poolAssocStep() = 1`, Poseidon2 made where it is 2), the association tree read from storage as an indexer
///         does, and its rebuild from the deposits the test made (`PqzPoolAssocKit`). UNAUDITED.
abstract contract PqzPoolAssocBase is PqzPoolRagequitBase, PqzPoolAssocKit {
    uint256 internal constant S_COUNTS = 126; // depositCount ‖ deliveryCount ‖ assocEpoch ‖ aspSeq
    uint256 internal constant S_ASSOC = 136; // Layout.assoc: counters, frontier, ring (A + 65 + 2j)
    uint256 internal constant S_ANODES = 262; // Layout.assocNodes

    /// A `CHAIN_DERIVED` `OFFCHAIN` kind-12 token (`CREATOR`, auditor off) of `matrix`: step 1 on Cauchy, 2 on Poseidon2.
    function _chain(uint8 matrix) internal returns (address t) {
        t = _make(V(12, true, matrix, CHAIN, true, false, false));
        _kitReset(matrix);
    }

    function _step(address t) internal view returns (uint8) {
        return IPqzPool(t).poolAssocStep();
    }

    /// PQP-0011's association leaf `H_5(H_6(π; n))`, by the token's matrix's hash library
    function _aleaf(address t, uint64 n) internal view returns (PqzPoolDigest memory) {
        uint8 m = IPqzPool(t).poolConfig().hashMatrix;
        uint256[8] memory label = PqzPoolDigestLib.unpack(_label(t, n));
        uint256[] memory x = new uint256[](8);
        for (uint256 i; i < 8; ++i) {
            x[i] = label[i];
        }
        return PqzPoolDigestLib.pack(IPqzPoolHash(_hashOf(m)).sponge(5, IPqzPool(t).poolConstant(), x));
    }

    function _assocRoot(address t) internal view returns (PqzPoolDigest memory r) {
        uint256 j = ((_pw(t, S_ASSOC) >> 128) - 1) % 30;
        (r.w0, r.w1) = (_pw(t, S_ASSOC + 65 + 2 * j), _pw(t, S_ASSOC + 66 + 2 * j));
    }

    function _assocNext(address t) internal view returns (uint64) {
        return uint64(_pw(t, S_ASSOC));
    }

    function _assocRootCount(address t) internal view returns (uint64) {
        return uint64(_pw(t, S_ASSOC) >> 128);
    }

    function _epoch(address t) internal view returns (uint64) {
        return uint64(_pw(t, S_COUNTS) >> 128);
    }

    function _excluded(address t, uint64 n) internal view returns (bool) {
        bool e = (_depositWord(t, n, 5) >> 112) & 0xff == 1;
        assertEq(
            IPqzPool(t).poolDeposit(n).excludeRef, e ? REF : bytes32(0), "PFS-0023: the reference stands with the flag"
        );
        return e;
    }

    /// the stored node at level `h`, index `i` (`assocNodes[h][i]`)
    function _anode(address t, uint256 h, uint256 i) internal view returns (PqzPoolDigest memory d) {
        uint256 s = uint256(keccak256(abi.encode(i, keccak256(abi.encode(h, ROOT + S_ANODES)))));
        (d.w0, d.w1) = (uint256(vm.load(t, bytes32(s))), uint256(vm.load(t, bytes32(s + 1))));
    }

    function _same(PqzPoolDigest memory a, PqzPoolDigest memory b) internal pure returns (bool) {
        return a.w0 == b.w0 && a.w1 == b.w1;
    }

    /// the rebuild's 32 siblings of leaf `j`
    function _siblings(uint256 j) internal view returns (PqzPoolDigest[] memory p) {
        p = new PqzPoolDigest[](32);
        for (uint256 i; i < 32; ++i) {
            p[i] = _kitNode(i, (j >> i) ^ 1);
        }
    }

    /// the path `poolExclude` takes for deposit `n` on `t`: the rebuild's siblings where 1, empty where 2
    function _pathFor(address t, uint64 n) internal view returns (PqzPoolDigest[] memory) {
        return _step(t) == 1 ? _siblings(n) : new PqzPoolDigest[](0);
    }

    /// `alice`'s public deposit (its association leaf in the rebuild)
    function _pubDep(address t, uint256 seed) internal returns (uint64 n) {
        n = _depositCount(t);
        _landPub(t, _pub(t, D1, 0, seed));
        _kitSet(n, _aleaf(t, n));
    }

    /// a step 1 (its leaf in the rebuild where the step is 1)
    function _hid1(address t, uint256 seed) internal returns (uint64 n) {
        n = _step1(t, seed);
        if (_step(t) == 1) _kitSet(n, _aleaf(t, n));
    }

    /// its step 2 (its leaf in the rebuild where the step is 2 and the record is not excluded)
    function _hid2(address t, uint64 n) internal {
        _complete(t, _n(t, n, _c(500 + n)));
        if (_step(t) == 2 && !_excluded(t, n)) _kitSet(n, _aleaf(t, n));
    }

    /// the issuer (bit 5) excludes deposit `n` with the path of `t`'s step (the rebuild then holds `0^8` there)
    function _excl(address t, uint64 n) internal {
        PqzPoolDigest[] memory p = _pathFor(t, n);
        vm.prank(issuer);
        IPqzPool(t).poolExclude(n, REF, p, EnvKit.codeUidOf(t));
        PqzPoolDigest memory z;
        _kitSet(n, z);
    }

    function _rootIsRebuild(address t, string memory what) internal view {
        _eq(_assocRoot(t), _kitRoot(), what);
    }

    /// op 13 calls of `mode` (0 `APPEND`, 1 `PATH`) among `r`
    function _op13(Vm.AccountAccess[] memory r, uint8 mode) internal pure returns (uint256 k) {
        for (uint256 i; i < r.length; ++i) {
            bool call = r[i].kind == VmSafe.AccountAccessKind.Call || r[i].kind == VmSafe.AccountAccessKind.StaticCall;
            if (
                call && r[i].account == PqzSafety.PQZ && r[i].data.length > 2 && uint8(r[i].data[0]) == 13
                    && uint8(r[i].data[2]) == mode
            ) ++k;
        }
    }

    /// the fixture `PRECOMPILE` `CHAIN_DERIVED` token of `matrix` (rows at every pool set for Cauchy, at the design set for
    /// Poseidon2)
    function _fixChain(uint8 matrix) internal pure returns (V memory) {
        return V(12, false, matrix, CHAIN, true, false, true);
    }

    /// the `assocRoot` a fixture row records
    function _rowAssocRoot(string memory variant, uint256 k) internal view returns (PqzPoolDigest memory d) {
        string memory j = vm.readFile(string.concat(_dir(), "entries.json"));
        uint256 i;
        while (
            keccak256(bytes(vm.parseJsonString(j, string.concat(".tokens[", vm.toString(i), "].variant"))))
                != keccak256(bytes(variant))
        ) {
            ++i;
        }
        string memory r = string.concat(".tokens[", vm.toString(i), "].rows[", vm.toString(k), "].assocRoot");
        (d.w0, d.w1) = (vm.parseJsonUint(j, string.concat(r, ".w0")), vm.parseJsonUint(j, string.concat(r, ".w1")));
    }
}

/// @notice pqz-pool L2 Task 18 (PQP-0007, PQP-0009, PQP-0037; PQP-0026 with `A1`): the association leaf `H_5(H_6(π; n))` at
///         index `depositNo` under `CHAIN_DERIVED`: where `poolAssocStep() = 1` the frontier's `APPEND` at step 1 and at the
///         public deposit (in `depositNo` order), where 2 the stored-node `PATH` at step 2 and at the public deposit; each
///         root the rebuild's (`OFFCHAIN`) or the fixture row's (`PRECOMPILE`, op 13 replayed and counted). A withdraw's
///         `aspRoot` is a root of the current epoch. UNAUDITED.
contract PqzPoolAssocTest is PqzPoolAssocBase {
    /// Where 1: each step 1 appends its leaf (`nextIndex` = the deposit count), its step 2 none; on the fixture token step
    /// 1 makes one `APPEND` on the association tree and leaves the row's `assocRoot`.
    function test_step1Inserts_whereAssocStep1() public {
        address t = _chain(0);
        assertEq(_step(t), 1);
        uint64 n0 = _hid1(t, 11);
        assertEq(_assocNext(t), 1, "one leaf per step 1");
        _rootIsRebuild(t, "after step 1 of deposit 0");
        uint64 n1 = _hid1(t, 12);
        assertEq(_assocNext(t), 2, "in depositNo order");
        _rootIsRebuild(t, "after step 1 of deposit 1");
        PqzPoolDigest memory r = _assocRoot(t);
        _hid2(t, n0);
        _hid2(t, n1);
        assertEq(_assocNext(t), 2, "step 2 inserts none");
        assertTrue(_same(_assocRoot(t), r), "step 2: the root unchanged");
        // the op path
        V memory v = _fixChain(0);
        string memory name = _name(v);
        address f = _make(v);
        _loadScript(name);
        (IPqzToken.PqzTransferArgs memory a, PqzPoolDigest memory c, PqzPoolDelivery memory d, bytes memory st,) =
            _row(name);
        _accept(st, P);
        vm.startStateDiffRecording();
        IPqzPool(f).mtxPoolDepositHidden(a, c, d, P, _pqAuth(), "", _verdictFor(f, st, P));
        Vm.AccountAccess[] memory rec = vm.stopAndReturnStateDiff();
        assertEq(_op13(rec, 0), 1, "one APPEND, the association tree's");
        assertEq(_op13(rec, 1), 0, "no PATH");
        assertEq(_assocNext(f), 1);
        _eq(_assocRoot(f), _rowAssocRoot(name, 0), "the row's assocRoot");
    }

    /// Where 2: step 1 inserts nothing (the root `z_32`); step 2 writes the leaf at level 0 and its path, one `PATH` beside
    /// the note `APPEND` on the fixture token, the row's `assocRoot`.
    function test_step2Inserts_whereAssocStep2() public {
        address t = _chain(1);
        assertEq(_step(t), 2);
        uint64 n0 = _hid1(t, 21);
        _rootIsRebuild(t, "step 1: no association leaf");
        assertEq(_anode(t, 0, n0).w0, 0, "no level-0 node before step 2");
        _hid2(t, n0);
        _eq(_anode(t, 0, n0), _aleaf(t, n0), "the leaf at level 0");
        _rootIsRebuild(t, "after step 2");
        vm.skip(!_set()); // the Poseidon2 fixture token is the design set's
        V memory v = _fixChain(1);
        string memory name = _name(v);
        address f = _rowToken(v);
        Row memory w = _row2(name);
        _arm(w);
        vm.startStateDiffRecording();
        IPqzPool(f).mtxPoolDepositComplete(w.n, w.proof, noVerdict());
        Vm.AccountAccess[] memory rec = vm.stopAndReturnStateDiff();
        assertEq(_op13(rec, 0), 1, "the note APPEND");
        assertEq(_op13(rec, 1), 1, "one PATH");
        _eq(_assocRoot(f), _rowAssocRoot(name, 1), "the row's assocRoot");
    }

    /// The Fable review's D-4 (PQP-0007, PQP-0111): the token's op 13 calls come in the order `entries.json` records them.
    /// The fixture's step-1 Cauchy token's public deposit (row 2): the note `APPEND`, then the association `APPEND`, each
    /// input byte for byte at its position (the stand-in answers by input, and the gas suite only counts calls).
    function test_op13Order_isTheRows() public {
        vm.skip(!_set()); // the fixture tokens are the design set's
        V memory v = _fixChain(0);
        string memory name = _name(v);
        address f = _rowToken(v);
        Row memory w = _row2(name);
        _arm(w);
        IPqzPool(f).mtxPoolDepositComplete(w.n, w.proof, noVerdict());
        (PqzPoolPublicDeposit memory p, bytes memory ain, bytes memory aout,,) = _rowPub(name);
        pq.loadRow(ain, aout);
        _give(f, alice, D1 * SCALE);
        string memory j = vm.readFile(string.concat(_dir(), "entries.json"));
        uint256 i;
        while (
            keccak256(bytes(vm.parseJsonString(j, string.concat(".tokens[", vm.toString(i), "].variant"))))
                != keccak256(bytes(name))
        ) {
            ++i;
        }
        string memory r = string.concat(".tokens[", vm.toString(i), "].rows[2]");
        assertEq(vm.parseJsonString(j, string.concat(r, ".entry")), "mtxPoolDepositPublic", "row 2");
        bytes[] memory want = abi.decode(vm.parseJson(j, string.concat(r, ".merkle[*].input")), (bytes[]));
        assertEq(want.length, 2, "two op 13 calls recorded");
        vm.startStateDiffRecording();
        _send(f, p);
        Vm.AccountAccess[] memory rec = vm.stopAndReturnStateDiff();
        uint256 k;
        for (uint256 x; x < rec.length; ++x) {
            bool call =
                rec[x].kind == VmSafe.AccountAccessKind.Call || rec[x].kind == VmSafe.AccountAccessKind.StaticCall;
            if (!call || rec[x].account != PqzSafety.PQZ || rec[x].data.length == 0 || uint8(rec[x].data[0]) != 13) {
                continue;
            }
            assertLt(k, want.length, "no more op 13 calls than recorded");
            assertEq(rec[x].data, want[k], string.concat("op 13 call ", vm.toString(k), ": the recorded input"));
            ++k;
        }
        assertEq(k, want.length, "every recorded call, in order");
    }

    /// The public deposit inserts its leaf in either step: one `APPEND` beside the note's where 1, one `PATH` where 2.
    function test_publicDeposit_insertsAssocLeaf() public {
        for (uint8 m; m < 2; ++m) {
            address t = _chain(m);
            _pubDep(t, 31);
            _pubDep(t, 32);
            _rootIsRebuild(t, "after two public deposits");
            if (m == 0) assertEq(_assocNext(t), 2);
            else _eq(_anode(t, 0, 1), _aleaf(t, 1), "the leaf at level 0");
        }
        for (uint8 m; m < 2; ++m) {
            if (m == 1 && !_set()) return;
            V memory v = _fixChain(m);
            string memory name = _name(v);
            address f = _rowToken(v);
            Row memory w = _row2(name);
            _arm(w);
            IPqzPool(f).mtxPoolDepositComplete(w.n, w.proof, noVerdict());
            (PqzPoolPublicDeposit memory p,,,,) = _rowPub(name);
            _give(f, alice, D1 * SCALE);
            vm.startStateDiffRecording();
            _send(f, p);
            Vm.AccountAccess[] memory rec = vm.stopAndReturnStateDiff();
            assertEq(_op13(rec, 0), m == 0 ? 2 : 1, "APPEND: the note's, and the association's where 1");
            assertEq(_op13(rec, 1), m == 0 ? 0 : 1, "PATH: one where 2");
            _eq(_assocRoot(f), _rowAssocRoot(name, 2), "the row's assocRoot");
        }
    }

    /// PQP-0026 with `A1`: after an exclusion (a new epoch) a root of the earlier epoch is `UnknownAspRoot()`; the current
    /// root lands (control).
    function test_withdraw_aspRootWindow_ofCurrentEpoch() public {
        address t = _chain(0);
        _pubDep(t, 41);
        _pubDep(t, 42);
        _pubDep(t, 43);
        PqzPoolDigest memory old = _assocRoot(t);
        _excl(t, 0);
        assertEq(_epoch(t), 1, "a new epoch");
        PqzPoolWithdraw memory w = _w(t, 4100);
        w.aspRoot = old;
        IPqzToken.PqzSignedVerdict memory v = _provedW(t, w);
        vm.expectRevert(IPqzPool.UnknownAspRoot.selector);
        IPqzPool(t).mtxPoolWithdraw(w, P, v);
        w.aspRoot = _assocRoot(t);
        _withdraw(t, w);
        assertEq(_kind(t, w.nullifier), 1, "the current epoch's root lands");
    }
}
