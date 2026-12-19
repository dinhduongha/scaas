// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {console2, Vm} from "forge-std/Test.sol";
import {MetaTxLib} from "../../../src/common/MetaTxLib.sol";
import {UAKinds} from "../../../src/ua/UAKinds.sol";
import {IUARegistry} from "../../../src/ua/IUARegistry.sol";
import {PqzCore} from "../../../src/pqz/PqzCore.sol";
import {PqzCt} from "../../../src/pqz/PqzCt.sol";
import {PqzSet} from "../../../src/pqz/PqzSet.sol";
import {IPqzToken} from "../../../src/pqz/IPqzToken.sol";
import {NormalPqzToken} from "../../../src/pqz/NormalPqzToken.sol";
import {IPqzPool} from "../../../src/pqz/pool/IPqzPool.sol";
import {
    PqzPoolDelivery,
    PqzPoolDigest,
    PqzPoolLink,
    PqzPoolLinkOpen,
    PqzPoolNoteIn,
    PqzPoolOutput,
    PqzPoolRagequit,
    PqzPoolWithdraw,
    PqzPoolWithdrawStepA,
    PqzPoolWithdrawStepB
} from "../../../src/pqz/pool/PqzPoolTypes.sol";
import {MtxDigest} from "../../helpers/MtxDigest.sol";
import {GasMeter, RegistryKindBurner, kindRows} from "../PqzStateGas.t.sol";
import {PqzPoolGasBase} from "./PqzPoolGas.t.sol";

/// @notice The measurement of `REST` and `REST_FLOOR` (CTR-PQZ-0028's Change of 2026-12-16 (2), R1, controller calls T24c-1
///         and T24c-2) over the pool's verdict-carrying entries at the set of the build, each in its dearest variant and
///         state: an `OFFCHAIN` opening token with the link and the auditor, `CREATOR` (a pass delivery on step A and the
///         public withdraw), of kind 4 and of kind 12 under `CHAIN_DERIVED`; the payouts of step B and the hidden ragequit
///         with both openings; the note tree (and the association tree) at index `2^31 − 1` (the last level's first use) and
///         at `2^32 − 1`, the dearer kept; each ring of 30 roots full, the accepted root its last; step 1 relayed
///         (`executeMetaTransaction`, an ECDSA envelope signer, fee 7), every other entry a direct call; no mock left: the
///         registry the real one, a native EOA verifier, the holder's ML-DSA-65 at 151,718. Outside it, two stated limits
///         of the contract spec's §10: the hidden ragequit with both openings at `n2560-kmax16384` (over 2^24 with any
///         verifier; the table `ragequit-n2560`), and step 2 under `poolAssocStep() = 2` (a chain without the ML-DSA
///         precompile), logged by `test_offchainRest_assocStep2_statedLimit`. UNAUDITED.
contract PqzPoolRestTest is PqzPoolGasBase {
    uint256 internal constant RKEY = 0xA11CE;
    uint256 internal constant A_TREE = 136; // Layout.assoc: counters, frontier, ring (65 + 2j)

    /// the smallest signature the bound counts (a native id's, CTR-UA-0016: 192 + 1,024)
    uint256 internal constant EOA_SIG = 1_216;

    uint8 internal constant STEP1 = 0;
    uint8 internal constant STEP2 = 1;
    uint8 internal constant WITHDRAW = 2;
    uint8 internal constant STEPA = 3;
    uint8 internal constant STEPB = 4;
    uint8 internal constant LINK = 5;
    uint8 internal constant RAGEQUIT_PUB = 6;
    uint8 internal constant RAGEQUIT_HID = 7;

    /// One token and one case of each entry on it, landed up to the entry.
    struct Case {
        address t;
        PqzPoolNoteIn n2;
        PqzPoolWithdraw w9;
        PqzPoolWithdrawStepA a9;
        PqzPoolWithdrawStepB b11;
        PqzPoolOutput o11;
        PqzPoolLinkOpen lo;
        PqzPoolLink lk;
        PqzPoolRagequit rp;
        PqzPoolRagequit rh;
        PqzPoolOutput oh;
    }

    Case[2] internal cs;
    uint256 internal k; // the case in use, its token `L`
    address internal L;
    /// controller call T24c-3's rows: the verdict's signature bytes (0: the native one)
    uint256 internal kindSig;
    uint256 internal maxStd;
    uint256 internal maxFloor;

    // ------------------------------------------------------------------ the fixture

    function _openingOf(uint256 seed) internal pure returns (IPqzToken.PqzOpening memory o) {
        (o.mlkemCt, o.x25519Eph, o.sealedSeed) =
        (_blob(seed, PqzCore.MLKEM_CT), keccak256(abi.encode("eph", seed)), _blob(seed + 1, PqzCore.SEALED_SEED));
    }

    function _opened(uint256 seed) internal pure returns (PqzPoolOutput memory o, bytes32 h) {
        o = _outH(seed, true).o;
        (o.openingTo, o.openingAuditor) = (_openingOf(seed + 10), _openingOf(seed + 20));
        h = keccak256(abi.encode(o.openingTo, o.openingAuditor));
    }

    /// Step 1's arguments on the opening token: `uFrom` and the auditor's opening (the sink takes none, PQP-0020).
    function _args1(uint256 seed) internal view returns (IPqzToken.PqzTransferArgs memory a) {
        a = _sinkArgs(L, seed, true);
        (a.uFrom, a.openingAuditor) = (_blob(seed + 30, PqzCt.PK), _openingOf(seed + 31));
    }

    function _aspOf() internal view returns (PqzPoolDigest memory r) {
        if (IPqzPool(L).poolAssocStep() == 0) return r;
        uint256 j = ((_pw(L, A_TREE) >> 128) - 1) % 30;
        (r.w0, r.w1) = (_pw(L, A_TREE + 65 + 2 * j), _pw(L, A_TREE + 66 + 2 * j));
    }

    function _wl(uint256 s, bool pass) internal view returns (PqzPoolWithdraw memory w) {
        w = _wl(L, s);
        w.aspRoot = _aspOf();
        if (pass) (w.vMemo, w.delivery) = (PqzPoolDigest(uint256(5) << 192 | uint256(6) << 128, 0), _dFull(s + 6));
    }

    function _al(uint256 s, bool pass) internal view returns (PqzPoolWithdrawStepA memory a) {
        a = _al(L, s);
        a.aspRoot = _aspOf();
        if (pass) (a.vMemo, a.delivery) = (PqzPoolDigest(uint256(5) << 192 | uint256(6) << 128, 0), _dFull(s + 6));
    }

    /// Case `i`: the opening token of `v` and its entries, landed up to each through the mocked registry (`_unmock` after
    /// the last case).
    function _fixture(uint256 i, V memory v) internal {
        vOpening = true;
        (k, L) = (i, _make(v));
        vOpening = false;
        Case storage x = cs[i];
        x.t = L;
        (uint64 d0, uint32 i0) = (_depositCount(L), uint32(IPqzPool(L).poolNextIndex()));
        _landPub(L, _pub(L, D1, 0, 3001));
        _landPub(L, _pub(L, D1, 0, 3002));
        x.n2 = _n(L, _depositCount(L), _c(3040));
        _land(L, _args1(3003), _c(3003), _dEmpty());
        PqzPoolWithdraw memory w = _wl(3110, false);
        _withdraw(L, w);
        PqzPoolWithdrawStepA memory a = _al(3120, false);
        _stepA(L, a);
        PqzPoolLink memory l = _lk(3130).k;
        _link(L, _lo(L, a.nullifier, l), l);
        _public(NormalPqzToken(L), vm.addr(RKEY), 1000);
        x.b11 = _sb(a);
        (x.o11, x.b11.openingsHash) = _opened(3150);
        l = _lk(3160).k;
        (x.lo, x.lk) = (_lo(L, w.nullifier, l), l);
        x.rp = _rq(L, d0, i0, 1, 3170);
        x.rh = _rq(L, d0, i0, 2, 3180);
        (x.oh, x.rh.openingsHash) = _opened(3190);
        (x.w9, x.a9) = (_wl(3210, v.c), _al(3220, v.c));
        _fullRing(S_RING - 65);
        if (IPqzPool(L).poolAssocStep() != 0) _fullRing(A_TREE);
    }

    /// The tree at layout slot `at`: 60 roots pushed, the ring's slots 0 to 28 others', slot 29 its current root.
    function _fullRing(uint256 at) internal {
        uint256 c = _pw(L, at);
        uint256 j = ((c >> 128) - 1) % 30;
        (uint256 r0, uint256 r1) = (_pw(L, at + 65 + 2 * j), _pw(L, at + 66 + 2 * j));
        _set(at, c & type(uint128).max | uint256(60) << 128);
        for (uint256 i; i < 29; ++i) {
            PqzPoolDigest memory d = _c(7000 + i);
            _set(at + 65 + 2 * i, d.w0);
            _set(at + 66 + 2 * i, d.w1);
        }
        _set(at + 123, r0);
        _set(at + 124, r1);
    }

    function _set(uint256 slot, uint256 v) internal {
        vm.store(L, bytes32(ROOT + slot), bytes32(v));
    }

    /// The next index `n` in the tree at `at`, `res` of its leaves reserved (a free slot is `n + res < 2^32`).
    function _next(uint256 at, uint256 n, uint256 res) internal {
        _set(at, _pw(L, at) >> 128 << 128 | res << 64 | n);
    }

    // ------------------------------------------------------------------ the entries

    function _what(uint8 e) internal pure returns (string memory) {
        return [
            "pool step 1 (mtxPoolDepositHidden), the opening, relayed",
            "pool step 2 (mtxPoolDepositComplete)",
            "pool public withdraw (mtxPoolWithdraw), the link, a pass delivery",
            "pool step A (mtxPoolWithdrawStepA), the link, a pass delivery",
            "pool step B (mtxPoolWithdrawStepB), both openings",
            "pool link (mtxPoolLink)",
            "pool ragequit (mtxPoolRagequit), public payout",
            "pool ragequit (mtxPoolRagequit), hidden payout, both openings"
        ][e];
    }

    function _len(uint8 e) internal view returns (uint256) {
        if (e != STEP1) {
            return _maxProof(
                ["", "NOTE-IN", "WITHDRAW", "WITHDRAW-COMMIT", "NOTE-OUT", "LINK", "RAGEQUIT-PUB", "RAGEQUIT-HID"][e]
            );
        }
        // op 1 on an opening token: the set's largest split proof, or op 1's where the set has no split vectors
        uint256 n = _op1Proof().length;
        string memory p = string.concat(vm.projectRoot(), "/../vectors/pqz/", PqzSet.NAME, "/proof_pqzl_split.json");
        if (!vm.exists(p)) return n;
        string memory j = vm.readFile(p);
        for (uint256 i;; ++i) {
            string memory q = string.concat(".rows[", vm.toString(i), "]");
            if (!vm.keyExistsJson(j, q)) return n;
            uint256 l = vm.parseJsonUint(j, string.concat(q, ".proof_bytes"));
            if (l > n) n = l;
        }
        return n;
    }

    function _signed(bytes32 psid, bytes memory st, bytes memory proof)
        internal
        view
        returns (IPqzToken.PqzSignedVerdict memory sv)
    {
        sv = _verdict(L, psid, st, proof);
        if (kindSig != 0) sv.sig.signature = new bytes(kindSig);
    }

    function _cdOf(uint8 e, bytes memory proof) internal view returns (bytes memory) {
        IPqzPool t = IPqzPool(L);
        if (e == STEP1) return _cdStep1(proof);
        bytes32 id = t.poolPsid();
        if (e == STEP2) {
            return abi.encodeCall(
                t.mtxPoolDepositComplete, (cs[k].n2, proof, _signed(id, t.poolNoteInStatement(cs[k].n2), proof))
            );
        }
        if (e == WITHDRAW) {
            return
                abi.encodeCall(
                    t.mtxPoolWithdraw, (cs[k].w9, proof, _signed(id, t.poolWithdrawStatement(cs[k].w9), proof))
                );
        }
        if (e == STEPA) {
            return abi.encodeCall(
                t.mtxPoolWithdrawStepA, (cs[k].a9, proof, _signed(id, t.poolStepAStatement(cs[k].a9), proof))
            );
        }
        if (e == STEPB) {
            return abi.encodeCall(
                t.mtxPoolWithdrawStepB,
                (cs[k].b11, cs[k].o11, proof, _signed(id, t.poolStepBStatement(cs[k].b11, cs[k].o11), proof))
            );
        }
        if (e == LINK) {
            return abi.encodeCall(
                t.mtxPoolLink, (cs[k].lo, cs[k].lk, proof, _signed(id, t.poolLinkStatement(cs[k].lo, cs[k].lk), proof))
            );
        }
        PqzPoolRagequit memory r = e == RAGEQUIT_PUB ? cs[k].rp : cs[k].rh;
        PqzPoolOutput memory o;
        if (e == RAGEQUIT_HID) o = cs[k].oh;
        return
            abi.encodeCall(
                t.mtxPoolRagequit, (r, o, proof, _pqAuth(), _signed(id, t.poolRagequitStatement(r, o), proof))
            );
    }

    /// Step 1 relayed as the debits of `PqzVerifierRest.t.sol` are, the delivery populated.
    function _cdStep1(bytes memory proof) internal view returns (bytes memory) {
        MetaTxLib.MetaTransaction memory m;
        (m.from, m.validUntil, m.mode, m.fee) = (vm.addr(RKEY), block.timestamp + 1 hours, MetaTxLib.MODE_FEE_FIXED, 7);
        IPqzToken.PqzTransferArgs memory a = _args1(3300);
        (PqzPoolDigest memory c, PqzPoolDelivery memory d) = (_c(3300), _dFull(3300));
        bytes memory st = IPqzPool(L).poolDepositHiddenStatement(a, c, d, _addrBinding(NormalPqzToken(L), m));
        m.data = abi.encodeCall(
            IPqzPool.mtxPoolDepositHidden,
            (a, c, d, proof, _pqAuth(), "", _signed(NormalPqzToken(L).proofSystemId(), st, proof))
        );
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(RKEY, MtxDigest.metaTx(L, m));
        return abi.encodeWithSignature(
            "executeMetaTransaction((address,bytes,uint256,uint256,uint256,uint32,address,uint256,address),bytes)",
            m,
            abi.encodePacked(r, s, v)
        );
    }

    /// Entry `e` at tree index `n`, its proof the set's largest of its relation over both matrices.
    function _rest(uint8 e, uint256 n, string memory row) internal returns (uint256 reg) {
        uint256 free; // the row's memory given back at its end: a set's rows together pass forge's memory limit
        assembly { free := mload(0x40) }
        uint256 s = vm.snapshotState();
        _next(S_RING - 65, n, e == STEP2 ? 1 : 0);
        if (IPqzPool(L).poolAssocStep() != 0) _next(A_TREE, n, 0);
        uint256 l = _len(e);
        bytes memory cd = _cdOf(e, _filler(l));
        (uint256 std, uint256 floor) = _measure(cd, string.concat(row, " | ", _what(e), ", proof ", vm.toString(l)));
        vm.revertToState(s);
        if (kindSig == 0 && std > maxStd) maxStd = std;
        if (kindSig == 0 && floor > maxFloor) {
            if (floor <= (1 << 24) - 64 * EOA_SIG) {
                maxFloor = floor;
            } else {
                // no verifier fits beside it: a bound holding it would refuse every `OFFCHAIN` token of the set
                assertTrue(
                    e == RAGEQUIT_HID && keccak256(bytes(PqzSet.NAME)) == keccak256("n2560-kmax16384"),
                    "the one entry over 2^24 by its own bytes"
                );
                console2.log("  outside REST_FLOOR, the stated limit of the contract spec's table ragequit-n2560");
            }
        }
        reg = std > floor ? std : floor;
        assembly { mstore(0x40, free) }
    }

    /// `cd` on `L` as its own transaction, measured cold under `isolate`: its two terms, `std` = 15,000 + calldata 4 / 16 +
    /// execution (`GasMeter`, its state gas taken out; the callee cold, 2,600 over the chain's warm `to`) and `floor` =
    /// 15,000 + 64 a byte (EIP-7976), the larger held to forge's regular gas.
    function _measure(bytes memory cd, string memory what) internal returns (uint256 std, uint256 floor) {
        uint256 s = vm.snapshotState();
        (bool ok, bytes memory ret) = L.call(cd);
        if (!ok) {
            assembly ("memory-safe") { revert(add(ret, 32), mload(ret)) }
        }
        Vm.Gas memory g = vm.lastCallGas();
        vm.revertToState(s);
        s = vm.snapshotState();
        std = meter.measure(L, cd);
        std = std - uint256(int256(vm.lastCallGas().gasStateUsed)) + 15_000 + _cdGas(cd);
        vm.revertToState(s);
        floor = 15_000 + 64 * cd.length;
        assertApproxEqAbs(g.gasTotalUsed, std > floor ? std : floor, 5_000, "regular = max(standard, floor)");
        console2.log(string.concat("REST ", PqzSet.NAME, " | ", what));
        console2.log("  regular, standard, floor", g.gasTotalUsed, std, floor);
    }

    // ------------------------------------------------------------------ the tests

    function _all(uint256 i, string memory row) internal {
        (k, L) = (i, cs[i].t);
        for (uint8 e; e < 8; ++e) {
            _rest(e, 2 ** 31 - 1, string.concat(row, ", index 2^31 - 1"));
            if (e <= STEPA) _rest(e, 2 ** 32 - 1, string.concat(row, ", index 2^32 - 1"));
        }
    }

    /// Set-sensitive (sets with a pool; controller call T24c-2): `REST` is the largest standard term and `REST_FLOOR` the
    /// largest floor term over the entries, each rounded up to 1,000 with nothing added (the 5,000 of `_measure` checks the
    /// decomposition only). The token's own entries (`test/pqz/PqzVerifierRest.t.sol`) are held at most these.
    function test_offchainRest_isTheCostliestVerdictEntry() public {
        _fixture(0, V(4, true, 0, ALL, true, true, true));
        _fixture(1, V(12, true, 0, CHAIN, true, true, true));
        _unmock();
        _all(0, "kind 4");
        _all(1, "kind 12, CHAIN_DERIVED");
        console2.log(string.concat("REST ", PqzSet.NAME, " | largest standard / largest floor"), maxStd, maxFloor);
        assertEq(PqzSet.PQZ_VERIFIER_REST_GAS, (maxStd + 999) / 1_000 * 1_000, "REST: the largest standard term");
        assertEq(
            PqzSet.PQZ_VERIFIER_REST_FLOOR_GAS, (maxFloor + 999) / 1_000 * 1_000, "REST_FLOOR: the largest floor term"
        );
    }

    /// The two figures at least every `_firstInsert_` row the set pins (`test/vectors/pqz-pool-gas/<set>.json`, review D-1).
    function test_offchainRest_coversTheFirstInserts() public view {
        string memory j = vm.readFile(string.concat("test/vectors/pqz-pool-gas/", PqzSet.NAME, ".json"));
        string[2] memory en = ["mtxPoolWithdraw", "mtxPoolWithdrawStepA"];
        string[4] memory at = ["index0", "levelWritten", "level20", "last"];
        for (uint256 i; i < 8; ++i) {
            string memory q = string.concat(".pqz_pool_", en[i / 4], "_firstInsert_", at[i % 4]);
            uint256 std = 15_000 + vm.parseJsonUint(j, string.concat(q, "_calldataGas"))
                + vm.parseJsonUint(j, string.concat(q, "_regular"));
            assertLe(std, PqzSet.PQZ_VERIFIER_REST_GAS, q);
            assertLe(
                15_000 + 64 * vm.parseJsonUint(j, string.concat(q, "_calldata")), PqzSet.PQZ_VERIFIER_REST_FLOOR_GAS, q
            );
        }
    }

    /// The stated limit (contract spec §10, "`OFFCHAIN` without the ML-DSA precompile"): step 2 of a `CHAIN_DERIVED` token
    /// made where the registry's ML-DSA-65 has no precompile inserts into both trees. Logged, outside `REST`: the bound
    /// admits a verifier this one entry may not fit with, which the issuer's choice of verifier decides there.
    function test_offchainRest_assocStep2_statedLimit() public {
        _fixture(0, V(12, true, 1, CHAIN, true, true, true));
        _unmock();
        assertEq(IPqzPool(L).poolAssocStep(), 2);
        _rest(STEP2, 2 ** 32 - 1, "STATED LIMIT, kind 12, p2, poolAssocStep() 2, index 2^32 - 1");
        assertGt(maxStd, PqzSet.PQZ_VERIFIER_REST_GAS, "above REST: if not, this limit has no case left");
    }

    /// The registry's check of the native verifier's verdict alone, cold.
    function _nativeCheck() internal returns (uint256 n) {
        bytes32 d = keccak256("T24c-3");
        (uint8 v, bytes32 r, bytes32 q) =
            vm.sign(VKEY, reg.uaAuthDigest(_offVerifier(), UAKinds.PURPOSE_PQZ_VERDICT, d));
        IUARegistry.UASig memory sig;
        sig.signature = abi.encodePacked(r, q, v);
        bytes memory cd =
            abi.encodeCall(IUARegistry.requireAuthorized, (_offVerifier(), UAKinds.PURPOSE_PQZ_VERDICT, d, sig));
        uint256 s = vm.snapshotState();
        n = new GasMeter().measure(address(reg), cd);
        vm.revertToState(s);
    }

    /// Controller call T24c-3: pool step A with a verdict of each verifier kind, the registry's check of the verifier at the
    /// kind's deployed cap plus the native check's own cost (measured alone, the registry cold), the signature the kind's
    /// largest. Upper bounds, measured; logged `KIND <set> | ...`.
    function test_offchainRest_perVerifierKind() public {
        _fixture(0, V(4, true, 0, ALL, true, true, true));
        _unmock();
        uint256 n = _nativeCheck();
        address impl = address(uint160(uint256(keccak256("T24c-3 registry copy"))));
        (string[6] memory names, uint256[6] memory w, uint256[6] memory a) = kindRows();
        for (uint256 i; i < 6; ++i) {
            uint256 s = vm.snapshotState();
            vm.etch(impl, address(reg).code);
            vm.etch(address(reg), address(new RegistryKindBurner(impl, _offVerifier(), w[i] + n, 0, 0)).code);
            kindSig = a[i];
            uint256 g = _rest(STEPA, 2 ** 32 - 1, string.concat("KIND ", names[i]));
            console2.log(
                string.concat("KIND ", PqzSet.NAME, " | pool step A | ", names[i], " | regular ", vm.toString(g)),
                g <= 1 << 24 ? "fits" : "OVER"
            );
            vm.revertToState(s);
        }
        kindSig = 0;
    }
}
