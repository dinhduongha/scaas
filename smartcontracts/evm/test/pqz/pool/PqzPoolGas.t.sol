// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {Test, console2} from "forge-std/Test.sol";
import {Vm, VmSafe} from "forge-std/Vm.sol";
import {MessageHashUtils} from "@openzeppelin/contracts/utils/cryptography/MessageHashUtils.sol";
import {UAKinds} from "../../../src/ua/UAKinds.sol";
import {PqzCore} from "../../../src/pqz/PqzCore.sol";
import {PqzCt} from "../../../src/pqz/PqzCt.sol";
import {PqzSet} from "../../../src/pqz/PqzSet.sol";
import {PqzSafety} from "../../../src/pqz/PqzSafety.sol";
import {IPqzToken} from "../../../src/pqz/IPqzToken.sol";
import {NormalPqzToken} from "../../../src/pqz/NormalPqzToken.sol";
import {ZetherTypes} from "../../../src/zether/ZetherTypes.sol";
import {IPqzPool} from "../../../src/pqz/pool/IPqzPool.sol";
import {
    PqzPoolAspRoot,
    PqzPoolDelivery,
    PqzPoolDepositRecord,
    PqzPoolDigest,
    PqzPoolLink,
    PqzPoolLinkOpen,
    PqzPoolOutput,
    PqzPoolPublicDeposit,
    PqzPoolRagequit,
    PqzPoolWithdraw,
    PqzPoolWithdrawHidden,
    PqzPoolWithdrawStepA,
    PqzPoolWithdrawStepB
} from "../../../src/pqz/pool/PqzPoolTypes.sol";
import {EnvKit} from "../../helpers/EnvKit.sol";
import {nid} from "../../helpers/Ids.sol";
import {noVerdict} from "../helpers/PqzVerdicts.sol";
import {GasBurner, GasMeter, RowBurner} from "../PqzStateGas.t.sol";
import {PqzPoolPins} from "./PqzPoolPins.sol";
import {
    IPqzPoolSigned,
    T_POOL_DELIVERY,
    T_POOL_DIGEST,
    poolDeliveryJson,
    poolDigestJson
} from "./PqzPoolDepositHidden.t.sol";
import {T_TRANSFER, transferJson} from "../../merge/PqzPairs.t.sol";
import {ecdsa} from "../../metatx/NamedEntry.t.sol";
import {typedDigest} from "../../zether/ZetherTyped.t.sol";
import {PqzPoolPrecompile, PqzPoolPrecompileKit} from "./PqzPoolPrecompile.sol";
import {PqzPoolLinkBase} from "./PqzPoolLink.t.sol";
import {GovernanceRouter} from "../../../src/governance/GovernanceRouter.sol";
import {GovernanceRouterTypes as T} from "../../../src/governance/GovernanceRouterBase.sol";
import {IGovernance} from "../../../src/governance/IGovernance.sol";
import {GovernanceBits} from "../../../src/governance/GovernanceBits.sol";
import {MetaTxLib} from "../../../src/common/MetaTxLib.sol";
import {IUARegistry} from "../../../src/ua/IUARegistry.sol";
import {OpenFactory} from "../../../src/factory/OpenFactory.sol";
import {PQZ_UID} from "../helpers/PqzRegistryBase.sol";
import {MockWallet} from "../../ua/UARegistryBase.sol";
import {SALTED_DOMAIN} from "../../metatx/NamedEntry.t.sol";

/// One call of the precompile's address from a contract, its gas: the `STATICCALL` alone (the input already in memory,
/// the answer not copied), the caller's view of what the stand-in charges.
contract PqzPoolCallProbe {
    function _call(bytes memory input) internal view returns (uint256 used) {
        address p = PqzSafety.PQZ;
        bool ok;
        assembly ("memory-safe") {
            let g := gas()
            ok := staticcall(gas(), p, add(input, 32), mload(input), 0, 0)
            used := sub(g, gas())
        }
        require(ok, "the call failed");
    }

    function cost(bytes calldata input) external view returns (uint256) {
        return _call(input);
    }

    /// Two calls of the same input in one transaction: the first (the address cold) and the second (warm).
    function twice(bytes calldata input) external view returns (uint256 first, uint256 second) {
        bytes memory m = input;
        first = _call(m);
        second = _call(m);
    }
}

/// A trivial call target: the meter's calibration (a call whose transaction the calldata floor does not bind).
contract PqzPoolNop {
    uint256 internal x;

    function poke() external {
        x = 1;
    }
}

/// @notice pqz-pool L2 Task 26 (controller call 4): the stand-in charges as the chain does. Op 13 one price per mode and
///         matrix, no length term (PQP-0054); a proof op its `(op, stmtLen, id)` row `+ 3 · ⌈len / 32⌉` (CTR-PQZ-0011); the
///         `− 2,900` once a transaction (the stand-in a cold account, the precompile warm); its lookup inside the charge.
///         UNAUDITED.
contract PqzPoolStandInGasTest is Test, PqzPoolPrecompileKit {
    PqzPoolPrecompile internal pq;
    PqzPoolCallProbe internal probe;
    /// what a call of a warm precompile costs its caller above the precompile's own charge (the `CALL`'s warm access)
    uint256 internal constant WARM = 100;
    /// the stand-in's own instructions outside its burn (the fallback's dispatch and return, ~300-450 measured, the same
    /// as `RowBurner`'s and `GasBurner`'s every other pin carries) and the burn loop's granularity
    uint256 internal constant SLACK = 600;
    /// two calls of one price: the same within the loop's granularity
    uint256 internal constant SAME = 200;

    function setUp() public {
        vm.skip(!PqzSet.HAS_POOL);
        pq = _standIn();
        _priceStandIn(pq);
        probe = new PqzPoolCallProbe();
    }

    function _op13(uint8 matrix, uint8 mode, uint256 len) internal pure returns (bytes memory b) {
        b = new bytes(len);
        (b[0], b[1], b[2]) = (bytes1(uint8(13)), bytes1(matrix), bytes1(mode));
        for (uint256 i = 3; i < len; ++i) {
            b[i] = bytes1(uint8(i));
        }
    }

    function _near(uint256 a, uint256 b, string memory what) internal pure {
        assertApproxEqAbs(a, b, SLACK, what);
    }

    /// Two op 13 calls of one mode and matrix, of different input lengths, burn the same; a refused input (the 32-byte zero
    /// word) the same as a valid one; the other mode, or the other matrix, its own price. Each call costs its caller the
    /// schedule's price plus a warm call (the stand-in's cold access offset by its `− 2,900`).
    function test_standIn_op13_fixedPrice() public {
        string memory p = vm.readFile(
            string.concat("../../pqz-core/nethermind/runs/2026-12-13-t13-pool-", PqzSet.NAME, "-engine-pqz.json")
        );
        uint256[4] memory price = [
            vm.parseJsonUint(p, ".schedules[0].poolAppendMdsGas"),
            vm.parseJsonUint(p, ".schedules[0].poolAppendP2Gas"),
            vm.parseJsonUint(p, ".schedules[0].poolPathMdsGas"),
            vm.parseJsonUint(p, ".schedules[0].poolPathP2Gas")
        ];
        bytes memory short = _op13(0, 0, 99);
        bytes memory long = _op13(0, 0, 20_003); // a length term would add 3 · 622 words
        pq.loadRow(short, new bytes(128));
        pq.loadRow(long, new bytes(128));
        uint256 a = probe.cost(short);
        uint256 b = probe.cost(long);
        assertApproxEqAbs(a, b, SAME, "APPEND mds: no length term");
        _near(a, price[0] + WARM, "APPEND mds: its price");
        bytes memory refused = _op13(0, 0, 200);
        pq.setNegative(refused, 2, 0);
        assertApproxEqAbs(probe.cost(refused), a, SAME, "a refused input: the same price");
        for (uint256 k = 1; k < 4; ++k) {
            bytes memory x = _op13(uint8(k % 2), uint8(k / 2), 300);
            pq.loadRow(x, new bytes(k / 2 == 1 ? 2048 : 128));
            _near(probe.cost(x), price[k] + WARM, "the mode and matrix select the price");
            assertTrue(price[k] != price[0] || k == 0, "another price");
        }
    }

    /// The stand-in's own work outside its burn (the dispatch, the answer's copy), against a bare burner of the same
    /// charge: a proof call against `RowBurner` at its row, an op 13 call against a fixed burner. Stated in the run file.
    function test_standIn_lookupOverhead() public {
        // a NOTE-IN input of this set's statement length, under the pool's first id (the row exists at each pool set)
        string memory p = vm.readFile(
            string.concat("../../pqz-core/nethermind/runs/2026-12-13-t13-pool-", PqzSet.NAME, "-engine-pqz.json")
        );
        uint256 len = vm.parseJsonUint(p, ".schedules[0].pqz[0].stmtLen");
        uint256 row = vm.parseJsonUint(p, ".schedules[0].pqz[0].gas");
        bytes32 id = vm.parseJsonBytes32(p, ".schedules[0].pqz[0].id");
        assertEq(vm.parseJsonUint(p, ".schedules[0].pqz[0].op"), 8, "the first row is op 8");
        bytes memory st = new bytes(len);
        assembly ("memory-safe") { mstore(add(st, 64), id) } // the id at statement offset 32 (input offset 37)
        bytes memory input = abi.encodePacked(uint8(8), uint32(len), st, new bytes(200_000));
        pq.accept(input);
        assertEq(pq.chargeOf(input), row + 3 * ((input.length + 31) / 32), "the row's charge");
        uint256 standIn = probe.cost(input);
        vm.etch(PqzSafety.PQZ, address(new RowBurner(row)).code);
        uint256 bare = probe.cost(input);
        console2.log("lookup overhead, proof call (stand-in - RowBurner):", standIn, bare);
        assertApproxEqAbs(standIn, bare, 2_000, "the proof call: the lookup is inside the charge");
        // op 13
        pq = _standIn();
        _priceStandIn(pq);
        bytes memory x = _op13(0, 0, 160);
        pq.loadRow(x, new bytes(128));
        uint256 s13 = probe.cost(x);
        uint256 price = vm.parseJsonUint(p, ".schedules[0].poolAppendMdsGas");
        vm.etch(PqzSafety.PQZ, address(new GasBurner(price - 2_900)).code);
        uint256 b13 = probe.cost(x);
        console2.log("lookup overhead, op 13 (stand-in - fixed burner):", s13, b13);
        assertApproxEqAbs(s13, b13, 1_000, "op 13: the lookup is inside the charge");
    }

    /// The Fable review's D-2: the schedule check `_rowed` reads holds the row's `(op, stmtLen, id)` and refuses a statement
    /// length or an id the schedule does not hold (where the stand-in would charge its smallest price and answer).
    function test_scheduledRows_missRefused() public view {
        string memory p = vm.readFile(
            string.concat("../../pqz-core/nethermind/runs/2026-12-13-t13-pool-", PqzSet.NAME, "-engine-pqz.json")
        );
        uint256 len = vm.parseJsonUint(p, ".schedules[0].pqz[0].stmtLen");
        bytes32 id = vm.parseJsonBytes32(p, ".schedules[0].pqz[0].id");
        for (uint256 k; k < 3; ++k) {
            bytes memory st = new bytes(len + (k == 1 ? 32 : 0));
            bytes32 x = k == 2 ? ~id : id;
            assembly ("memory-safe") { mstore(add(st, 64), x) }
            bytes memory input = abi.encodePacked(uint8(8), uint32(st.length), st, new bytes(100));
            assertEq(_scheduled(input), k == 0, k == 0 ? "the row" : k == 1 ? "another length" : "another id");
        }
    }

    /// The `− 2,900` once a transaction: two calls in one transaction cost the caller the same, the chain's price plus a
    /// warm call each (the first call's cold access and the stand-in's `− 2,900` cancel).
    function test_standIn_coldOnce() public {
        bytes memory x = _op13(1, 1, 400);
        pq.loadRow(x, new bytes(2048));
        (uint256 first, uint256 second) = probe.twice(x);
        assertApproxEqAbs(first, second, SAME, "the first call and the second: the same charge");
        _near(second, pq.chargeOf(x) + WARM, "the chain's price and a warm call");
    }
}

/// @notice pqz-pool L2 Task 26 (§10, PQP-0120; ARCH-POS-0033): the pool's gas pins, regular and state apart, at each set
///         with a pool, from the fixture tokens' scripts (`smartcontracts/vectors/pqz-pool/<set>/entries.json`, real
///         proofs and statements) replayed on a stand-in that charges as the chain does (`_priceStandIn`), every mock
///         cleared before the first entry: the holder's and the depositor's ML-DSA-65 authorization through the registry
///         at the precompile's 151,718 (`GasBurner` at `ML65`), op 1 at its row, an `OFFCHAIN` token's verdict signed by
///         a native EOA verifier. Each row is its own transaction (`isolate`): `<key>_tx` its regular gas as charged
///         (15,000 + max(standard, EIP-7976 floor)), `<key>_regular` its execution (the standard term less 15,000 and the
///         calldata; `GasMeter` where the floor binds), `<key>_state` its EIP-8037 state gas, `<key>` their sum,
///         `<key>_calldata` and `<key>_calldataGas` the call's bytes and their standard gas. Pinned in
///         `test/vectors/pqz-pool-gas/<set>.json` (`POOL_GAS_WRITE=true` writes) and, at the design set, in the SDK's
///         `test/vectors/sdk_gas/PqzToken.json` (`sgPinKey`). CTR-PQZ-0083's landing code moved the public deposit by +13 and
///         +51 and the ASP root by +61 regular, state unmoved: read as module O's code layout, no control build. UNAUDITED.
abstract contract PqzPoolGasBase is PqzPoolLinkBase, PqzPoolPins {
    uint256 internal constant VKEY = 0xA77E57;
    /// the holder's and the depositor's ML-DSA-65 at the precompile's figure (`PQZ_DEBIT_MIN_GAS`'s, controller call
    /// T24c-1 (1))
    uint256 internal constant ML65_GAS = 151_718;
    /// the decomposition's check: `_tx` against 15,000 + max(standard, floor) rebuilt from the row's parts
    uint256 internal constant REBUILD_TOL = 500;

    /// the meter's call above a transaction's own execution (the callee cold here, the transaction's `to` warm)
    uint256 internal meterDelta;
    GasMeter internal meter;

    function _offVerifier() internal view virtual override returns (bytes32) {
        return nid(vm.addr(VKEY));
    }

    function setUp() public virtual override {
        super.setUp();
        _priceStandIn(pq);
        meter = new GasMeter();
        PqzPoolNop nop = new PqzPoolNop();
        bytes memory cd = abi.encodeCall(PqzPoolNop.poke, ());
        uint256 s = vm.snapshotState();
        uint256 m = meter.measure(address(nop), cd);
        m -= uint256(int256(vm.lastCallGas().gasStateUsed)); // its own statement: the order of a binary's operands is open
        vm.revertToState(s);
        (bool ok,) = address(nop).call(cd);
        assertTrue(ok);
        Vm.Gas memory g = vm.lastCallGas();
        uint256 e = g.gasTotalUsed - 15_000 - _cdGas(cd);
        meterDelta = m - e;
    }

    /// Every mock cleared (the fixture's op 1 / 6 / 7 / 15 answers and the registry's), the stand-in answering the
    /// precompile's ops alone, ML-DSA-65 at its precompile figure.
    function _unmock() internal {
        vm.clearMockedCalls();
        vm.etch(ML65, address(new GasBurner(ML65_GAS - 2_900)).code);
        // op 15 answered by the stand-in itself (its price the schedule's, `setPrices`): a token made after this
        pq.setPoolSelftest(PqzSet.POOL_SELFTEST, 0);
    }

    function _key(string memory entry, string memory variant) internal pure returns (string memory) {
        return string.concat("pqz_pool_", entry, "_", vm.replace(variant, "-", "_"));
    }

    /// `t` after one `setAuditor`: from epoch 1 on an audited payout writes the epoch's word beside its entry (`PqzCore._recordShared`),
    /// which no key names. The auditor's UA stays, so every statement does.
    function _auditorReplaced(address t) internal {
        uint256 w = uint256(vm.load(t, bytes32(PQZ_ROOT)));
        vm.store(t, bytes32(PQZ_ROOT), bytes32(w | (1 << 208))); // `auditorEpoch`, slot 0 byte 26
        (uint32 epoch,,,,) = NormalPqzToken(t).auditorState();
        assertEq(epoch, 1, "one replacement");
    }

    /// a pinned row's op 13 calls held to `cntA` `APPEND` and `cntP` `PATH` under matrix `m13` when `cntOn`
    bool internal cntOn;
    uint256 internal cntA;
    uint256 internal cntP;
    uint8 internal m13;

    /// The Fable review's D-2: every proof-op call among `r` (ops 1, 8–12, 14) has its `(op, stmtLen, id)` row in the
    /// loaded schedule, so no pinned row priced a call the chain's plugin refuses (the zero word) at the schedule's smallest.
    function _rowed(Vm.AccountAccess[] memory r, string memory what) internal view {
        for (uint256 i; i < r.length; ++i) {
            bool call = r[i].kind == VmSafe.AccountAccessKind.Call || r[i].kind == VmSafe.AccountAccessKind.StaticCall;
            if (!call || r[i].account != PqzSafety.PQZ || r[i].data.length == 0) continue;
            uint8 op = uint8(r[i].data[0]);
            if (op != 1 && (op < 8 || op > 12) && op != 14) continue;
            assertTrue(
                _scheduled(r[i].data), string.concat(what, ": a proof call of op ", vm.toString(op), " has its row")
            );
        }
    }

    /// op 13 calls among `r` of `mode_` (0 `APPEND`, 1 `PATH`, 0xff either) under the token's matrix
    function _n13(Vm.AccountAccess[] memory r, uint8 mode_) internal view returns (uint256 k) {
        for (uint256 i; i < r.length; ++i) {
            bool call = r[i].kind == VmSafe.AccountAccessKind.Call || r[i].kind == VmSafe.AccountAccessKind.StaticCall;
            if (!call || r[i].account != PqzSafety.PQZ || r[i].data.length < 3 || uint8(r[i].data[0]) != 13) continue;
            if (mode_ == 0xff) ++k;
            else if (uint8(r[i].data[2]) == mode_ && uint8(r[i].data[1]) == m13) ++k;
        }
    }

    function _held13(Vm.AccountAccess[] memory rec, string memory what) internal view {
        _rowed(rec, what);
        assertEq(_n13(rec, 0xff), cntA + cntP, string.concat(what, ": op 13 calls"));
        assertEq(_n13(rec, 0), cntA, string.concat(what, ": APPEND"));
        assertEq(_n13(rec, 1), cntP, string.concat(what, ": PATH"));
    }

    /// `cd` sent to `t` as its own transaction and pinned as `key`; the state after it kept.
    function _row(string memory key, address t, bytes memory cd) internal {
        _rowFrom(key, address(this), t, cd);
    }

    /// The same, sent by `from` (an issuer's direct call, a relayer's): the meter, which calls from itself, is taken only
    /// for a sender of its own (from another sender the row must be standard-bound: its execution is the transaction's).
    function _rowFrom(string memory key, address from, address t, bytes memory cd) internal {
        uint256 m;
        uint256 mState;
        if (from == address(this)) {
            uint256 s = vm.snapshotState();
            m = meter.measure(t, cd);
            mState = uint256(int256(vm.lastCallGas().gasStateUsed));
            vm.revertToState(s);
        }
        if (cntOn) vm.startStateDiffRecording();
        vm.prank(from);
        (bool ok, bytes memory ret) = t.call(cd);
        if (!ok) {
            assembly ("memory-safe") { revert(add(ret, 32), mload(ret)) }
        }
        if (cntOn) _held13(vm.stopAndReturnStateDiff(), key);
        Fig memory f;
        Vm.Gas memory g = vm.lastCallGas();
        (f.tx, f.state, f.len, f.cg) = (g.gasTotalUsed, uint256(int256(g.gasStateUsed)), cd.length, _cdGas(cd));
        uint256 floor = 15_000 + 64 * f.len;
        if (from == address(this)) assertEq(f.state, mState, "the meter's state gas: the transaction's");
        else assertGt(f.tx, floor, "another sender's row: standard-bound");
        // the execution: the transaction's own where its standard term is what it paid, else the meter's
        f.reg = f.tx > floor ? f.tx - 15_000 - f.cg : m - f.state - meterDelta;
        uint256 std = 15_000 + f.cg + f.reg;
        assertApproxEqAbs(f.tx, std > floor ? std : floor, REBUILD_TOL, "15,000 + max(standard, floor)");
        assertLe(f.tx, 1 << 24, "the transaction's regular gas within 2^24 (EIP-7825)");
        _pins(key, f);
    }

    /// The set's largest pool proof of `rel` over both hash matrices (`max-proof-len.json`): the bytes an `OFFCHAIN`
    /// token's verifier signs, whatever its matrix.
    function _maxProof(string memory rel) internal view returns (uint256 n) {
        return _maxProof("max-proof-len.json", rel);
    }

    /// The same from the vector file `file` of the set.
    function _maxProof(string memory file, string memory rel) internal view returns (uint256 n) {
        string memory j = vm.readFile(string.concat(_dir(), file));
        for (uint256 i;; ++i) {
            string memory k = string.concat(".rows[", vm.toString(i), "]");
            if (!vm.keyExistsJson(j, k)) break;
            if (keccak256(bytes(vm.parseJsonString(j, string.concat(k, ".relation")))) != keccak256(bytes(rel))) {
                continue;
            }
            uint256 l = vm.parseJsonUint(j, string.concat(k, ".maxProofLen"));
            if (l > n) n = l;
        }
        assertGt(n, 0, rel);
    }

    // ------------------------------------------------------------------ verdicts and the answers

    /// The verdict of the token's EOA verifier over `st` and `proof` under `psid` (`OFFCHAIN`), or none.
    function _verdict(address t, bytes32 psid, bytes memory st, bytes memory proof)
        internal
        view
        returns (IPqzToken.PqzSignedVerdict memory sv)
    {
        if (IPqzToken(t).pqzVerifyConfig().pqzVerifyMode != PqzCore.OFFCHAIN) return noVerdict();
        sv.pqzVerdict = IPqzToken.PqzVerdict(
            t,
            block.chainid,
            psid,
            keccak256(st),
            keccak256(proof),
            IPqzToken(t).pqzVerifyConfig().pqzVerifierEpoch,
            uint64(block.timestamp + 600)
        );
        bytes32 d =
            MessageHashUtils.toTypedDataHash(_sep(t), keccak256(abi.encode(PqzCore.VERDICT_TYPEHASH, sv.pqzVerdict)));
        (uint8 v, bytes32 r, bytes32 s) =
            vm.sign(VKEY, reg.uaAuthDigest(_offVerifier(), UAKinds.PURPOSE_PQZ_VERDICT, d));
        sv.sig.signature = abi.encodePacked(r, s, v);
    }

    /// The stand-in accepts exactly `u8(op) ‖ be32(|st|) ‖ st ‖ proof`.
    function _ok(uint8 op, bytes memory st, bytes memory proof) internal {
        pq.accept(abi.encodePacked(op, uint32(st.length), st, proof));
    }

    function _pv(address t, uint8 op, bytes memory st, bytes memory proof)
        internal
        returns (IPqzToken.PqzSignedVerdict memory)
    {
        _ok(op, st, proof);
        return _verdict(t, IPqzPool(t).poolPsid(), st, proof);
    }

    /// A filler of `n` bytes (a proof's length; its bytes are not read by the stand-in's accept set beyond the hash).
    function _filler(uint256 n) internal pure returns (bytes memory p) {
        p = new bytes(n);
        for (uint256 i; i < n; i += 32) {
            bytes32 w = keccak256(abi.encode("proof", i));
            assembly ("memory-safe") { mstore(add(add(p, 32), i), w) }
        }
    }

    /// This set's largest op 1 proof (`test/vectors/pqz-gas/<set>.json`, `TRANSFER`): step 1's (the row holds no proof).
    function _op1Proof() internal view returns (bytes memory) {
        string memory j = vm.readFile(string.concat(vm.projectRoot(), "/test/vectors/pqz-gas/", PqzSet.NAME, ".json"));
        return _filler(vm.parseJsonUint(j, ".pqzl['TRANSFER'].proof"));
    }

    /// Fields `u`, `v_1`, `v_2` (the last iff `a`) of a packed output from statement `st` at `off`.
    function _outAt(bytes memory st, uint256 off, bool a) internal pure returns (PqzPoolOutput memory o) {
        o.u = PqzCt.packMem(_slice(st, off, PqzCt.PK));
        o.vRecipient = PqzCt.packMem(_slice(st, off + PqzCt.PK, PqzCt.V));
        if (a) o.vAuditor = PqzCt.packMem(_slice(st, off + PqzCt.PK + PqzCt.V, PqzCt.V));
    }
}

/// A fixture token's script replayed (`PRECOMPILE` tokens at every pool set, the design set's two `OFFCHAIN` tokens): its
/// rows land in the script's `order` (the link before step B, controller call T16-1), the entries the token's form refuses
/// skipped. `mode` `PIN` pins each row, `COUNT` holds each row's op 13 calls to §10.1's table "The tree writes of each
/// entry" (PQP-0053), `QUIET` only lands them.
abstract contract PqzPoolScriptBase is PqzPoolGasBase {
    struct Ctx {
        address t;
        string name;
        string j;
        string row0; // the token's path in `entries.json`
        string tok; // its rows' path, up to the index
        bool a;
        bool c1;
        bool chain;
        bool off;
    }

    uint8 internal constant PIN = 0;
    uint8 internal constant COUNT = 1;
    uint8 internal constant QUIET = 2;
    bytes32 internal constant XREF = bytes32(uint256(0x5EF));

    Ctx internal x;
    uint8 internal mode;
    /// `PIN` the exclusion rows only, the others landed quietly (`PqzPoolExcludeGasTest`: its factory has the router)
    bool internal exclOnly;

    /// the fixture token named `name` (`_variants()`'s names), or false where the set has none of that name
    function _find(string memory name) internal view returns (bool, V memory) {
        V[] memory vs = _variants();
        for (uint256 i; i < vs.length; ++i) {
            if (keccak256(bytes(_name(vs[i]))) == keccak256(bytes(name))) return (true, vs[i]);
        }
        V memory none;
        return (false, none);
    }

    function _script(string memory name) internal {
        _open(name);
        _from(0);
    }

    /// The fixture token `name` made, its script loaded, every mock cleared.
    function _open(string memory name) internal {
        (bool has, V memory v) = _find(name);
        vm.skip(!has);
        x.t = _make(v);
        _afterMake();
        if (v.u) _auditorReplaced(x.t);
        x.name = name;
        x.a = v.u;
        x.c1 = v.c;
        (x.chain, x.off, m13) = (v.assoc == CHAIN, v.off, v.matrix);
        _loadScript(name);
        x.j = vm.readFile(string.concat(_dir(), "entries.json"));
        uint256 i;
        while (
            keccak256(bytes(vm.parseJsonString(x.j, string.concat(".tokens[", vm.toString(i), "].variant"))))
                != keccak256(bytes(name))
        ) {
            ++i;
        }
        x.row0 = string.concat(".tokens[", vm.toString(i), "]");
        x.tok = string.concat(x.row0, ".rows[");
        _unmock();
    }

    /// `poolAssocStep()` 2 (the stored-node association tree): the nodes above leaf `j` that an earlier leaf made are not there, as at
    /// the token's first insert. None is a sibling of `j`'s path, so the entry's `PATH` input stays.
    function _assocFresh(uint256 j) private {
        if (IPqzPool(x.t).poolAssocStep() != 2) return;
        for (uint256 h = 1; h <= 32; ++h) {
            if (j >> h != 0) continue;
            uint256 at = uint256(keccak256(abi.encode(uint256(0), keccak256(abi.encode(h, ROOT + 262))))); // `assocNodes[h][0]`
            vm.store(x.t, bytes32(at), 0);
            vm.store(x.t, bytes32(at + 1), 0);
        }
    }

    /// The words of a deposit entry `h` of the script that are 0 there and not in use, before its row is pinned, and the call pinned
    /// then: a row is the dearest a user meets under its key. The hidden deposit's number: above 0 its list word is made and the counter's
    /// is not, the script's first deposit the other way round, so the state is the same and the regular part is a write over another
    /// word (the list's word left dirty past its end). The public one: a salt, and the depositor's first deposit. The completion: the
    /// token's first, of deposit 1 (deposit 0's record again, the leaf the script's next, whose tree rows are loaded). Both are the token's
    /// first insert into a stored-node association tree (`_assocFresh`).
    function _inUse(bytes32 h, bytes memory cd) internal returns (bytes memory) {
        if (h == keccak256("mtxPoolDepositHidden")) {
            (IPqzToken.PqzTransferArgs memory a,,,,) = _row(x.name);
            bytes32 list = keccak256(abi.encode(a.fromUA, ROOT + S_DEPOSITS_OF));
            vm.store(x.t, keccak256(abi.encode(list)), bytes32(type(uint256).max));
        } else if (h == keccak256("mtxPoolDepositPublic")) {
            (PqzPoolPublicDeposit memory p,,,,) = _rowPub(x.name);
            vm.store(x.t, keccak256(abi.encode(p.depositor, ROOT + S_DEPOSITS_OF)), 0);
            p.salt = bytes16(uint128(0x5A17));
            _assocFresh(uint64(_pw(x.t, S_DEPOSIT_COUNT)));
            return abi.encodeCall(IPqzPool.mtxPoolDepositPublic, (p, _pqAuth()));
        } else if (h == keccak256("mtxPoolDepositComplete")) {
            bytes32 rec = keccak256(abi.encode(uint256(0), ROOT + S_DEPOSITS));
            bytes32 next = keccak256(abi.encode(uint256(1), ROOT + S_DEPOSITS));
            for (uint256 i; i < 7; ++i) {
                vm.store(x.t, bytes32(uint256(next) + i), vm.load(x.t, bytes32(uint256(rec) + i)));
            }
            bytes32 sink = vm.load(x.t, keccak256(abi.encode(uint256(0), ROOT + S_SINK_CREDIT)));
            vm.store(x.t, keccak256(abi.encode(uint256(1), ROOT + S_SINK_CREDIT)), sink);
            vm.store(x.t, bytes32(ROOT), bytes32(_pw(x.t, 0) + (1 << 64))); // `reservedLeaves`
            _counted(address(this), x.t, cd, 0, 0, "deposit 0's completion");
            vm.store(x.t, bytes32(ROOT + S_COMPLETED), 0);
            _assocFresh(1);
            Row memory w = _row2(x.name);
            w.n.depositNo = 1;
            (,,, w.n.leaf,) = _rowPub(x.name);
            bytes memory st = IPqzPool(x.t).poolNoteInStatement(w.n);
            return abi.encodeCall(IPqzPool.mtxPoolDepositComplete, (w.n, w.proof, _pv(x.t, 8, st, w.proof)));
        }
        return cd;
    }

    /// a hook after the token is made (a grant, before the mocks are cleared)
    function _afterMake() internal virtual {}

    /// The rows from `k0` on.
    function _from(uint256 k0) internal {
        uint256 n;
        while (vm.keyExistsJson(x.j, string.concat(x.tok, vm.toString(n), "]"))) ++n;
        uint256[] memory order = vm.parseJsonUintArray(x.j, string.concat(x.row0, ".order"));
        assertEq(order.length, n, "an order of every row");
        for (uint256 i = k0; i < n; ++i) {
            uint256 k = order[i]; // the stage's order (a link before its step B); the rows before a spend are in place
            string memory r = string.concat(x.tok, vm.toString(k), "]");
            if (vm.keyExistsJson(x.j, string.concat(r, ".refusal"))) continue; // an entry the token's form refuses
            // each row's memory released after it (the script's copies of `entries.json`, its row files and the
            // recorded accesses are not read again): forge's memory gas, not the rows', is what a long script runs out of
            uint256 fmp;
            assembly ("memory-safe") { fmp := mload(0x40) }
            _land(k);
            assembly ("memory-safe") { mstore(0x40, fmp) }
        }
    }

    function _files(string memory r) internal view returns (bytes memory st, bytes memory proof) {
        string memory f = vm.readFile(string.concat(_dir(), vm.parseJsonString(x.j, string.concat(r, ".rowFile"))));
        st = vm.parseJsonBytes(f, ".stmt");
        if (vm.keyExistsJson(f, ".proof")) proof = vm.parseJsonBytes(f, ".proof");
    }

    function _land(uint256 k) internal {
        string memory r = string.concat(x.tok, vm.toString(k), "]");
        string memory e = vm.parseJsonString(x.j, string.concat(r, ".entry"));
        bytes32 h = keccak256(bytes(e));
        bytes memory cd;
        if (h == keccak256("mtxPoolDepositHidden")) {
            cd = _cdHidden();
        } else if (h == keccak256("mtxPoolDepositComplete")) {
            cd = _cdComplete();
        } else if (h == keccak256("mtxPoolDepositPublic")) {
            cd = _cdPublic();
        } else if (h == keccak256("mtxPoolWithdraw")) {
            cd = _cdWithdraw(r);
        } else if (h == keccak256("mtxPoolWithdrawHidden")) {
            cd = _cdHiddenW(r);
        } else if (h == keccak256("mtxPoolWithdrawStepA")) {
            cd = _cdStepA(r);
        } else if (h == keccak256("mtxPoolWithdrawStepB")) {
            cd = _cdStepB(r);
        } else if (h == keccak256("mtxPoolLink")) {
            cd = _cdLink(r);
        } else if (h == keccak256("mtxPoolRagequit")) {
            cd = _cdRagequit(r);
        } else if (h == keccak256("mtxPoolPostAspRoot")) {
            cd = _cdAsp(r);
        } else {
            _exclusion(r, h); // poolExclude, mtxPqzPoolExclude
            return;
        }
        (uint256 a, uint256 p) = _writes(h);
        if (mode == PIN && exclOnly) {
            _counted(address(this), x.t, cd, a, p, e);
            return;
        }
        if (mode == PIN) {
            // each pinned row's op 13 calls held to §10.1's table too (`test_treeWrites_callsPerEntry` names the check)
            bool hidden = h == keccak256("mtxPoolDepositHidden");
            bool dep = hidden || h == keccak256("mtxPoolDepositPublic") || h == keccak256("mtxPoolDepositComplete");
            uint256 s = vm.snapshotState();
            bytes memory used;
            if (dep) {
                mode = QUIET; // what a completion lands before its row
                used = _inUse(h, cd);
                mode = PIN;
            }
            (cntOn, cntA, cntP) = (true, a, p);
            if (hidden) {
                uint256 s1 = vm.snapshotState();
                _row(_key("mtxPoolDepositHidden_UAEnvelope", x.name), x.t, _cdHiddenTwin());
                vm.revertToState(s1);
            }
            _row(_key(e, x.name), x.t, dep ? used : cd);
            cntOn = false;
            if (!dep) return;
            // the script goes on from its own deposit
            vm.revertToState(s);
        }
        _counted(address(this), x.t, cd, a, p, e);
    }

    /// `cd` sent by `from` to `t`, its op 13 calls of mode `APPEND` and `PATH` held to `a` and `p` (`COUNT`), or not
    /// counted (`QUIET`).
    function _counted(address from, address t, bytes memory cd, uint256 a, uint256 p, string memory what) internal {
        if (mode == COUNT) vm.startStateDiffRecording();
        vm.prank(from);
        (bool ok, bytes memory ret) = t.call(cd);
        if (!ok) {
            assembly ("memory-safe") { revert(add(ret, 32), mload(ret)) }
        }
        if (mode != COUNT) return;
        (cntA, cntP) = (a, p);
        _held13(vm.stopAndReturnStateDiff(), string.concat(x.name, " ", what));
    }

    /// §10.1's table "The tree writes of each entry" for the current token: its `APPEND` and `PATH` calls (an `OFFCHAIN`
    /// token makes none: the Solidity library; the scripts exclude no record before its step 2).
    function _writes(bytes32 h) internal view returns (uint256 a, uint256 p) {
        if (x.off) return (0, 0);
        uint8 st = x.chain ? IPqzPool(x.t).poolAssocStep() : 0;
        if (h == keccak256("mtxPoolDepositHidden")) return (st == 1 ? 1 : 0, 0);
        if (h == keccak256("mtxPoolDepositComplete")) return (1, st == 2 ? 1 : 0);
        if (h == keccak256("mtxPoolDepositPublic")) return (st == 1 ? 2 : 1, st == 2 ? 1 : 0);
        if (
            h == keccak256("mtxPoolWithdraw") || h == keccak256("mtxPoolWithdrawStepA")
                || h == keccak256("mtxPoolWithdrawHidden")
        ) return (1, 0);
        return (0, 0); // step B, both ragequits, the link, an ASP root
    }

    /// An exclusion row: its arguments sent directly by the issuer (`QUIET`, `COUNT`: an inserted leaf, two `PATH` where
    /// `poolAssocStep()` is 1 and one where 2), or `_pinExclusion`'s (`PIN`).
    function _exclusion(string memory r, bytes32 h) internal virtual {
        (uint64 n, bytes32 ref, PqzPoolDigest[] memory path, bytes32 cu) = _exclArgs(r);
        if (mode == PIN) {
            _pinExclusion(h, n, ref, path, cu);
            return;
        }
        uint256 p = IPqzPool(x.t).poolAssocStep() == 1 ? 2 : 1;
        _counted(issuer, x.t, abi.encodeCall(IPqzPool.poolExclude, (n, ref, path, cu)), 0, p, "exclusion");
    }

    function _pinExclusion(bytes32, uint64, bytes32, PqzPoolDigest[] memory, bytes32) internal virtual {}

    function _exclArgs(string memory r)
        internal
        view
        returns (uint64 n, bytes32 ref, PqzPoolDigest[] memory p, bytes32 cu)
    {
        n = uint64(vm.parseJsonUint(x.j, string.concat(r, ".args.depositNo")));
        ref = vm.parseJsonBytes32(x.j, string.concat(r, ".args.ref"));
        cu = vm.parseJsonBytes32(x.j, string.concat(r, ".args.chainUid_"));
        uint256 len = vm.keyExistsJson(x.j, string.concat(r, ".args.path[0]")) ? 32 : 0;
        p = new PqzPoolDigest[](len);
        for (uint256 i; i < len; ++i) {
            string memory at = string.concat(r, ".args.path[", vm.toString(i), "]");
            (p[i].w0, p[i].w1) =
            (vm.parseJsonUint(x.j, string.concat(at, ".w0")), vm.parseJsonUint(x.j, string.concat(at, ".w1")));
        }
    }

    function _cdHidden() internal returns (bytes memory) {
        // the statement the token builds (an OFFCHAIN token's `pk_f` is its scope's depositor key, not always the row's)
        (IPqzToken.PqzTransferArgs memory a, PqzPoolDigest memory c, PqzPoolDelivery memory d,,) = _row(x.name);
        bytes memory st = IPqzPool(x.t).poolDepositHiddenStatement(a, c, d, 0);
        bytes memory proof = _op1Proof();
        _ok(1, st, proof);
        IPqzToken.PqzSignedVerdict memory sv = _verdict(x.t, NormalPqzToken(x.t).proofSystemId(), st, proof);
        return abi.encodeCall(IPqzPool.mtxPoolDepositHidden, (a, c, d, proof, _pqAuth(), "", sv));
    }

    /// Step 1's `UAEnvelope` twin of the same row (PQP-0109, PQP-0120's first entry): `auth` by a native EOA over
    /// `UAPqzPoolDepositHidden`, fee 0, the statement under the envelope's binding, the depositor's `pqzAuth` as above.
    function _cdHiddenTwin() internal returns (bytes memory) {
        (IPqzToken.PqzTransferArgs memory a, PqzPoolDigest memory c, PqzPoolDelivery memory d,,) = _row(x.name);
        MetaTxLib.UAEnvelope memory u = _uaEnv(NormalPqzToken(x.t).mtxNonce(MetaTxLib.pad(signer), LANE));
        bytes memory st = IPqzPool(x.t).poolDepositHiddenStatement(a, c, d, _uaBindingOf(NormalPqzToken(x.t), u));
        bytes memory proof = _op1Proof();
        _ok(1, st, proof);
        IUARegistry.UASig memory auth = _twinAuth(u, transferJson(a), c, d, proof);
        IPqzToken.PqzSignedVerdict memory sv = _verdict(x.t, NormalPqzToken(x.t).proofSystemId(), st, proof);
        return abi.encodeCall(IPqzPoolSigned.mtxPoolDepositHidden, (u, a, c, d, proof, _pqAuth(), "", auth, sv));
    }

    function _twinAuth(
        MetaTxLib.UAEnvelope memory u,
        string memory args,
        PqzPoolDigest memory c,
        PqzPoolDelivery memory d,
        bytes memory proof
    ) internal view returns (IUARegistry.UASig memory s) {
        string memory m = string.concat('"commitment":', poolDigestJson(c), ',"delivery":', poolDeliveryJson(d), ",");
        m = _msgOf(u, _argMsg(args, m, proof, ""));
        string memory f = _argFields(
            true,
            "PqzTransferArgs",
            '{"name":"commitment","type":"PqzPoolDigest"},{"name":"delivery","type":"PqzPoolDelivery"},'
        );
        string memory nested = string.concat(",", T_TRANSFER, ",", T_POOL_DIGEST, ",", T_POOL_DELIVERY);
        s.signature = ecdsa(PK, typedDigest(x.t, "UAPqzPoolDepositHidden", f, nested, m));
    }

    function _cdComplete() internal returns (bytes memory) {
        Row memory w = _row2(x.name);
        bytes memory st = IPqzPool(x.t).poolNoteInStatement(w.n);
        return abi.encodeCall(IPqzPool.mtxPoolDepositComplete, (w.n, w.proof, _pv(x.t, 8, st, w.proof)));
    }

    function _cdPublic() internal returns (bytes memory) {
        (PqzPoolPublicDeposit memory p,,,,) = _rowPub(x.name);
        _give(x.t, p.depositor, uint256(p.denomination) * SCALE);
        return abi.encodeCall(IPqzPool.mtxPoolDepositPublic, (p, _pqAuth()));
    }

    function _cdWithdraw(string memory r) internal returns (bytes memory) {
        (bytes memory st, bytes memory proof) = _files(r);
        string memory a = string.concat(r, ".args.");
        PqzPoolWithdraw memory w;
        w.chainUid = vm.parseJsonBytes32(x.j, string.concat(a, "chainUid"));
        w.token = vm.parseJsonAddress(x.j, string.concat(a, "token"));
        w.root = _dg(x.j, string.concat(a, "root"));
        w.aspRoot = _dg(x.j, string.concat(a, "aspRoot"));
        w.nullifier = _dg(x.j, string.concat(a, "nullifier"));
        w.changeLeaf = _dg(x.j, string.concat(a, "changeLeaf"));
        w.vMemo = _dg(x.j, string.concat(a, "vMemo"));
        w.salt = bytes16(vm.parseJsonBytes(x.j, string.concat(a, "salt")));
        w.recipient = vm.parseJsonBytes32(x.j, string.concat(a, "recipient"));
        w.amount = uint64(vm.parseJsonUint(x.j, string.concat(a, "amount")));
        w.relayer = vm.parseJsonAddress(x.j, string.concat(a, "relayer"));
        w.fee = uint64(vm.parseJsonUint(x.j, string.concat(a, "fee")));
        w.feeRecipient = vm.parseJsonBytes32(x.j, string.concat(a, "feeRecipient"));
        w.linkCommit = _dg(x.j, string.concat(a, "linkCommit"));
        w.feeL = uint64(vm.parseJsonUint(x.j, string.concat(a, "feeL")));
        w.validUntilBlock = uint64(vm.parseJsonUint(x.j, string.concat(a, "validUntilBlock")));
        assertEq(vm.parseJsonUint(x.j, string.concat(a, "delivery.kemScheme")), 0, "the row's empty delivery");
        st = IPqzPool(x.t).poolWithdrawStatement(w);
        return abi.encodeCall(IPqzPool.mtxPoolWithdraw, (w, proof, _pv(x.t, 9, st, proof)));
    }

    function _cdHiddenW(string memory r) internal returns (bytes memory) {
        (bytes memory st, bytes memory proof) = _files(r);
        string memory a = string.concat(r, ".args.");
        PqzPoolWithdrawHidden memory w;
        w.chainUid = vm.parseJsonBytes32(x.j, string.concat(a, "chainUid"));
        w.token = vm.parseJsonAddress(x.j, string.concat(a, "token"));
        w.root = _dg(x.j, string.concat(a, "root"));
        w.nullifier = _dg(x.j, string.concat(a, "nullifier"));
        w.changeLeaf = _dg(x.j, string.concat(a, "changeLeaf"));
        w.vMemo = _dg(x.j, string.concat(a, "vMemo"));
        w.salt = bytes16(vm.parseJsonBytes(x.j, string.concat(a, "salt")));
        w.recipient = vm.parseJsonBytes32(x.j, string.concat(a, "recipient"));
        w.recipientKeyVersion = uint64(vm.parseJsonUint(x.j, string.concat(a, "recipientKeyVersion")));
        w.relayer = vm.parseJsonAddress(x.j, string.concat(a, "relayer"));
        w.fee = uint64(vm.parseJsonUint(x.j, string.concat(a, "fee")));
        w.feeRecipient = vm.parseJsonBytes32(x.j, string.concat(a, "feeRecipient"));
        w.openingsHash = vm.parseJsonBytes32(x.j, string.concat(a, "openingsHash"));
        w.validUntilBlock = uint64(vm.parseJsonUint(x.j, string.concat(a, "validUntilBlock")));
        PqzPoolOutput memory o = _outAt(st, 440 + (x.c1 ? 32 : 0) + PqzCt.PK * (x.a ? 2 : 1), x.a);
        st = IPqzPool(x.t).poolWithdrawHiddenStatement(w, o);
        return abi.encodeCall(IPqzPool.mtxPoolWithdrawHidden, (w, o, proof, _pv(x.t, 10, st, proof)));
    }

    function _cdStepA(string memory r) internal returns (bytes memory) {
        (, bytes memory proof) = _files(r);
        PqzPoolWithdrawStepA memory w = _argsA(x.j, r);
        bytes memory st = IPqzPool(x.t).poolStepAStatement(w);
        return abi.encodeCall(IPqzPool.mtxPoolWithdrawStepA, (w, proof, _pv(x.t, 9, st, proof)));
    }

    function _cdStepB(string memory r) internal returns (bytes memory) {
        (bytes memory st, bytes memory proof) = _files(r);
        uint256 off = 304 + PqzCt.PK * (x.a ? 2 : 1);
        assertEq(st.length, off + PqzCt.PK + PqzCt.V * (x.a ? 2 : 1), "NOTE-OUT's length");
        PqzPoolOutput memory o = _outAt(st, off, x.a);
        PqzPoolWithdrawStepB memory b = _argsB(x.j, r);
        st = IPqzPool(x.t).poolStepBStatement(b, o);
        return abi.encodeCall(IPqzPool.mtxPoolWithdrawStepB, (b, o, proof, _pv(x.t, 11, st, proof)));
    }

    function _cdLink(string memory r) internal returns (bytes memory) {
        (bytes memory st, bytes memory proof) = _files(r);
        string memory a = string.concat(r, ".args.");
        PqzPoolLinkOpen memory o;
        o.chainUid = vm.parseJsonBytes32(x.j, string.concat(a, "chainUid"));
        o.token = vm.parseJsonAddress(x.j, string.concat(a, "token"));
        o.nullifier = _dg(x.j, string.concat(a, "nullifier"));
        o.linkHash = vm.parseJsonBytes32(x.j, string.concat(a, "linkHash"));
        o.relayer = vm.parseJsonAddress(x.j, string.concat(a, "relayer"));
        o.feeRecipient = vm.parseJsonBytes32(x.j, string.concat(a, "feeRecipient"));
        o.validUntilBlock = uint64(vm.parseJsonUint(x.j, string.concat(a, "validUntilBlock")));
        PqzPoolLink memory k = PqzPoolLink(
            PqzCt.packMem(_slice(st, 304 + PqzCt.PK, PqzCt.PK)), PqzCt.packMem(_slice(st, 304 + 2 * PqzCt.PK, PqzCt.V))
        );
        st = IPqzPool(x.t).poolLinkStatement(o, k);
        return abi.encodeCall(IPqzPool.mtxPoolLink, (o, k, proof, _pv(x.t, 14, st, proof)));
    }

    function _cdRagequit(string memory r) internal returns (bytes memory) {
        (bytes memory st, bytes memory proof) = _files(r);
        string memory a = string.concat(r, ".args.");
        PqzPoolRagequit memory q;
        q.chainUid = vm.parseJsonBytes32(x.j, string.concat(a, "chainUid"));
        q.token = vm.parseJsonAddress(x.j, string.concat(a, "token"));
        q.depositor = vm.parseJsonBytes32(x.j, string.concat(a, "depositor"));
        q.depositNo = uint64(vm.parseJsonUint(x.j, string.concat(a, "depositNo")));
        q.leafIndex = uint32(vm.parseJsonUint(x.j, string.concat(a, "leafIndex")));
        q.nullifier = _dg(x.j, string.concat(a, "nullifier"));
        q.payout = uint8(vm.parseJsonUint(x.j, string.concat(a, "payout")));
        q.amount = uint64(vm.parseJsonUint(x.j, string.concat(a, "amount")));
        q.keyVersion = uint64(vm.parseJsonUint(x.j, string.concat(a, "keyVersion")));
        q.salt = bytes16(vm.parseJsonBytes(x.j, string.concat(a, "salt")));
        q.openingsHash = vm.parseJsonBytes32(x.j, string.concat(a, "openingsHash"));
        q.validUntilBlock = uint64(vm.parseJsonUint(x.j, string.concat(a, "validUntilBlock")));
        PqzPoolOutput memory o;
        if (q.payout == 2) o = _outAt(st, 472 + PqzCt.PK * (x.a ? 2 : 1), x.a);
        return abi.encodeCall(IPqzPool.mtxPoolRagequit, (q, o, proof, _pqAuth(), _pv(x.t, 12, st, proof)));
    }

    function _cdAsp(string memory r) internal view returns (bytes memory) {
        string memory a = string.concat(r, ".args.");
        PqzPoolAspRoot memory p = PqzPoolAspRoot(
            vm.parseJsonBytes32(x.j, string.concat(a, "chainUid")),
            vm.parseJsonAddress(x.j, string.concat(a, "token")),
            _dg(x.j, string.concat(a, "root")),
            vm.parseJsonUint(x.j, string.concat(a, "batch")),
            vm.parseJsonUint(x.j, string.concat(a, "nonce")),
            uint64(vm.parseJsonUint(x.j, string.concat(a, "validUntilBlock")))
        );
        return abi.encodeCall(IPqzPool.mtxPoolPostAspRoot, (p, _pqAuth()));
    }
}

/// The pins of the scripts' rows, one test per fixture token, and the checks over them (§10, PQP-0120, ARCH-POS-0033).
contract PqzPoolGasTest is PqzPoolScriptBase {
    // ------------------------------------------------------------------ one test per fixture token

    function test_gas_k4_precompile_mds_all_A0C0L0U0() public {
        _script("k4-precompile-mds-all-A0C0L0U0");
    }

    function test_gas_k4_precompile_mds_all_A0C0L0U1() public {
        _script("k4-precompile-mds-all-A0C0L0U1");
    }

    function test_gas_k4_precompile_mds_all_A0C1L0U0() public {
        _script("k4-precompile-mds-all-A0C1L0U0");
    }

    function test_gas_k4_precompile_mds_all_A0C1L0U1() public {
        _script("k4-precompile-mds-all-A0C1L0U1");
    }

    function test_gas_k4_offchain_mds_all_A0C0L0U0() public {
        _script("k4-offchain-mds-all-A0C0L0U0");
    }

    function test_gas_k4_offchain_mds_all_A0C1L0U1() public {
        _script("k4-offchain-mds-all-A0C1L0U1");
    }

    function test_gas_k4_precompile_mds_all_A0C0L1U1() public {
        _script("k4-precompile-mds-all-A0C0L1U1");
    }

    function test_gas_k4_precompile_mds_all_A0C1L1U1() public {
        _script("k4-precompile-mds-all-A0C1L1U1");
    }

    function test_gas_k4_precompile_mds_named_A1C0L0U1() public {
        _script("k4-precompile-mds-named-A1C0L0U1");
    }

    function test_gas_k4_precompile_mds_named_A1C0L1U1() public {
        _script("k4-precompile-mds-named-A1C0L1U1");
    }

    function test_gas_k4_precompile_mds_named_A1C1L1U1() public {
        _script("k4-precompile-mds-named-A1C1L1U1");
    }

    function test_gas_k12_precompile_mds_chain_A1C1L0U1() public {
        _script("k12-precompile-mds-chain-A1C1L0U1");
    }

    function test_gas_k12_precompile_mds_chain_A1C1L1U1() public {
        _script("k12-precompile-mds-chain-A1C1L1U1");
    }

    function test_gas_k4_precompile_p2_all_A0C1L0U1() public {
        _script("k4-precompile-p2-all-A0C1L0U1");
    }

    function test_gas_k4_precompile_p2_all_A0C0L0U1() public {
        _script("k4-precompile-p2-all-A0C0L0U1");
    }

    /// the public withdraw with `NAMED_ASP` (`A1`): the row of every pool set (plan Task 26's mutant
    /// `gas-pin-reads-other-variant`)
    function test_gas_withdraw_A1() public {
        _script("k4-precompile-p2-named-A1C1L1U1");
    }

    function test_gas_k12_precompile_p2_chain_A1C1L0U1() public {
        _script("k12-precompile-p2-chain-A1C1L0U1");
    }

    // ------------------------------------------------------------------ the checks

    /// PQP-0053: per entry and `poolAssocStep()`, a `PRECOMPILE` token's op 13 calls are §10.1's table's, by mode and
    /// count, and an `OFFCHAIN` token makes none: held on every row the `test_gas_` scripts land (`_land` counts while it
    /// pins: one replay per token, the test's memory being forge's limit). Here, where `poolAssocStep() = 2` (the design
    /// set's Poseidon2 `CHAIN_DERIVED` token), a record excluded before its step 2 (`status = 1`, flag only, no op 13 call)
    /// has a step 2 of the note `APPEND` alone, no `PATH`.
    function test_treeWrites_callsPerEntry() public {
        mode = COUNT;
        V memory p2 = V(12, false, 1, CHAIN, true, false, true);
        (bool has,) = _find(_name(p2));
        if (!has) return;
        _open(_name(p2));
        assertEq(IPqzPool(x.t).poolAssocStep(), 2, "the stored-node tree");
        _from0Only();
        PqzPoolDigest[] memory none;
        _counted(
            issuer, x.t, abi.encodeCall(IPqzPool.poolExclude, (0, XREF, none, EnvKit.codeUidOf(x.t))), 0, 0, "excl"
        );
        _counted(address(this), x.t, _cdComplete(), 1, 0, "step 2 of an excluded record");
    }

    /// row 0 (step 1) of the open script, counted
    function _from0Only() internal {
        string memory r = string.concat(x.tok, "0]");
        assertEq(vm.parseJsonString(x.j, string.concat(r, ".entry")), "mtxPoolDepositHidden");
        _counted(address(this), x.t, _cdHidden(), 0, 0, "step 1");
    }

    /// ARCH-POS-0033 over the generated table (`test/vectors/pqz-pool-gas/<set>.json`): every row's sum is its regular
    /// plus its state, and its transaction's regular gas is `15,000 + max(standard, floor)` rebuilt from the row's regular
    /// (execution only, the state apart) and calldata.
    function test_rows_regularAndStateApart() public view {
        string memory j = vm.readFile(_pinFile());
        string[] memory keys = vm.parseJsonKeys(j, "$");
        uint256 n;
        for (uint256 i; i < keys.length; ++i) {
            if (!vm.contains(keys[i], "_tx")) continue;
            string memory b = vm.replace(keys[i], "_tx", "");
            uint256 reg = vm.parseJsonUint(j, string.concat(".", b, "_regular"));
            uint256 st = vm.parseJsonUint(j, string.concat(".", b, "_state"));
            assertEq(vm.parseJsonUint(j, string.concat(".", b)), reg + st, string.concat(b, ": regular + state"));
            uint256 std = 15_000 + vm.parseJsonUint(j, string.concat(".", b, "_calldataGas")) + reg;
            uint256 floor = 15_000 + 64 * vm.parseJsonUint(j, string.concat(".", b, "_calldata"));
            assertApproxEqAbs(
                vm.parseJsonUint(j, string.concat(".", keys[i])),
                std > floor ? std : floor,
                REBUILD_TOL,
                string.concat(b, ": 15,000 + max(standard, floor) from the row's regular")
            );
            ++n;
        }
        assertGt(n, 0, "rows");
    }

    /// PQP-0120's table over the generated rows (review G-4): each entry it names has its row for every fixture token of the
    /// set whose form takes the entry (a `PRECOMPILE` and an `OFFCHAIN` token where the set has both), the hidden deposit's
    /// `UAEnvelope` twin and the four kinds' creation among them; the exclusion direct and by the router. At the design set
    /// the same keys are in the SDK's `sdk_gas/PqzToken.json` (the `reference/` rows with the `variant` key: L4 Task 18).
    function test_rows_cover_PQP0120() public view {
        string memory j = vm.readFile(_pinFile());
        string memory sg = vm.readFile(string.concat(vm.projectRoot(), "/test/vectors/sdk_gas/PqzToken.json"));
        bool design = keccak256(bytes(PqzSet.NAME)) == keccak256("n2304-kmax4096");
        string memory ej = vm.readFile(string.concat(_dir(), "entries.json"));
        uint256 n;
        for (uint256 i;; ++i) {
            string memory tk = string.concat(".tokens[", vm.toString(i), "]");
            if (!vm.keyExistsJson(ej, tk)) break;
            string memory name = vm.parseJsonString(ej, string.concat(tk, ".variant"));
            if (vm.contains(name, "-TAX")) {
                // a taxed form's token: its own entry is pinned per form in `PqzPoolTaxGas.t.sol`, its other rows are the
                // untaxed tokens' entries
                assertEq(
                    vm.parseJsonString(ej, string.concat(tk, ".rows[2].entry")), "mtxPoolPayWithTax", "a taxed token"
                );
                continue;
            }
            for (uint256 k;; ++k) {
                string memory r = string.concat(tk, ".rows[", vm.toString(k), "]");
                if (!vm.keyExistsJson(ej, r)) break;
                if (vm.keyExistsJson(ej, string.concat(r, ".refusal"))) continue;
                string memory e = vm.parseJsonString(ej, string.concat(r, ".entry"));
                if (vm.contains(e, "xclude")) continue; // their own contract's rows, below
                _has(j, sg, design, _key(e, name));
                if (keccak256(bytes(e)) == keccak256("mtxPoolDepositHidden")) {
                    _has(j, sg, design, _key("mtxPoolDepositHidden_UAEnvelope", name));
                }
                ++n;
            }
        }
        assertGt(n, 20, "the entries' rows");
        string[4] memory ks = ["k4", "k5", "k12", "k13"];
        for (uint256 i; i < 4; ++i) {
            _has(j, sg, design, string.concat("pqz_pool_createToken_fresh_", ks[i]));
        }
        _has(j, sg, design, _key("poolExclude", "k12-precompile-mds-chain-A1C1L0U1"));
        string memory rt = "gov_router_mtxPqzPoolExclude_fresh_pqzpool1271_k12_precompile_mds_chain_A1C1L0U1";
        assertTrue(vm.keyExistsJson(j, string.concat(".", rt)), rt);
    }

    function _has(string memory j, string memory sg, bool design, string memory k) internal view {
        assertTrue(vm.keyExistsJson(j, string.concat(".", k, "_tx")), string.concat(k, ": no row of this set"));
        assertTrue(!design || vm.keyExistsJson(sg, string.concat(".", k)), string.concat(k, ": no sdk_gas row"));
    }

    /// §10's fresh-slot budget (contract.md#fresh-slots) over the generated table: an entry's state gas is at most its
    /// places' slots at 97,920 (its steady writes, the place maxima of the table it can write, the counters and the root
    /// rings the current state prices), plus, for an entry that stores a payload by SSTORE2, its bytes at 1,530 (two packed
    /// ciphertexts, an auditor leg and 2,048 bytes of delivery and headers at most), the account (183,600) and its `STOP`
    /// byte. A figure above is a finding (Step 3).
    function test_gas_state_withinBudget() public view {
        string memory j = vm.readFile(_pinFile());
        string[] memory keys = vm.parseJsonKeys(j, "$");
        uint256 n;
        for (uint256 i; i < keys.length; ++i) {
            if (!vm.contains(keys[i], "_tx") || !vm.contains(keys[i], "pqz_pool_")) continue;
            string memory b = vm.replace(keys[i], "_tx", "");
            if (vm.contains(b, "createToken_")) continue; // a creation, not an entry: `PqzPoolRelease.t.sol` holds it
            (uint256 slots, bool blob) = _budget(b);
            uint256 cap = slots * 97_920;
            // a payload: at most two packed ciphertexts and an auditor leg, and 2,048 bytes of delivery and headers
            if (blob) cap += 1_530 * (2 * PqzCt.CTP + 2 * PqzCt.VP + 2_048) + 183_600 + 1_530;
            uint256 st = vm.parseJsonUint(j, string.concat(".", b, "_state"));
            assertLe(st, cap, string.concat(b, ": state within the fresh-slot budget"));
            ++n;
        }
        assertGt(n, 0, "rows");
    }

    /// An entry's slots (contract.md#fresh-slots): the counters (4) and the note ring while it fills (2), the leaf (2) and
    /// the note frontier (2) where it inserts, the association frontier (2) and ring (2), or the stored path (66) and
    /// ring (2), where it writes the association tree; its records and logs as the table names them; each public balance
    /// paid (3 recipients and `UA_POOL`); the epoch word; whether it stores a payload.
    function _budget(string memory k) internal pure returns (uint256 s, bool blob) {
        s = 4 + 2; // the counters, the note ring
        bool chain = vm.contains(k, "_chain_");
        if (vm.contains(k, "mtxPoolDepositHidden_")) {
            // the record (2: `depositNo`'s words), the delivery entry, `pending[i]`, `entryPtr`, the depositor's queue
            s += 2 + 1 + 1 + 1 + 1 + (chain ? 2 + 2 + 2 : 0); // + the association leaf, frontier, ring (step 1, where 1)
            if (vm.contains(k, "_UAEnvelope_")) s += 1; // the envelope's nonce
            blob = true;
        } else if (vm.contains(k, "mtxPoolDepositComplete_")) {
            s += 2 + 2 + 1 + (chain ? 66 + 2 : 0); // the leaf, the frontier, the completion log; where 2 the stored path
        } else if (vm.contains(k, "mtxPoolDepositPublic_")) {
            // the leaf, the frontier, the record (2), the depositor's balance and nonce, `UA_POOL`'s balance, the delivery
            s += 2 + 2 + 2 + 2 + 1 + 1 + (chain ? 66 + 2 + 2 : 0);
        } else if (vm.contains(k, "mtxPoolPostAspRoot_")) {
            s += 2 + 1 + 1; // a ring slot's two words, `aspSeq`, the ASP's nonce
        } else {
            // the spending entries: the change leaf and the frontier (2 + 2), the per-nullifier record (5 words),
            // `spendKey`, the spend event, the step-A or link record (5), the queue header, the epoch word, the payees
            s += 2 + 2 + 5 + 1 + 1 + 5 + 1 + 1 + 4;
            blob = !vm.contains(k, "mtxPoolWithdraw_") && !vm.contains(k, "mtxPoolWithdrawStepA_");
        }
    }
}

/// pqz-pool L2 Task 26 Step 1 (review R2-2, CTR-GOV-0034, §10.1's exclusion rows): the exclusion on the real token, direct
/// (`poolExclude` by the issuer) and relayed (the merged `GovernanceRouter`'s `mtxPqzPoolExclude` into it), replacing Task
/// 2's router-and-stub row as the SDK's source (`SdkGasRouter.t.sol`'s `_stub` keys stay as the router's floor). The token
/// is the fixture's `PRECOMPILE` `CHAIN_DERIVED` kind 12 token (`poolAssocStep()` 1: the 32-member path, two `PATH`
/// calls; at the design set also the Poseidon2 one, 2: the empty path, one call), its script replayed to its exclusion
/// rows (the direct row, then the relayed row's arguments in a fresh op), its factory's router made after the factory so
/// the rows' addresses hold. The holder is a granted ERC-1271 wallet whose owner is an ECDSA key (variant `pqzpool1271`),
/// a fresh lane and a used one; an `msig` holder is not measured (the fixture's registry has no `msig` kind). Pinned in
/// `test/vectors/pqz-pool-gas/<set>.json` and, at the design set, `sdk_gas/{PqzToken,GovernanceRouter}.json`. UNAUDITED.
contract PqzPoolExcludeGasTest is PqzPoolScriptBase {
    uint256 internal constant GWK = 0xA0D1;
    uint256 internal constant XLANE = 9;
    address internal constant SENDER = address(0x5EAD);
    string internal constant PRE = "gov_router_mtxPqzPoolExclude_";

    GovernanceRouter internal router;
    address internal wallet;
    uint256 internal freshFigure;

    /// the fixture's factory first (its address, so the rows' token addresses, unmoved), the merged router after it
    function _newFactory() internal override returns (OpenFactory f) {
        f = new OpenFactory(nid(registrar));
        router = new GovernanceRouter(PQZ_UID, address(reg), address(0), false, address(f));
        EnvKit.configure(f, PQZ_UID, notice, address(router));
    }

    function _afterMake() internal override {
        wallet = address(new MockWallet(vm.addr(GWK), 0, 0, address(reg)));
        IGovernance.GrantTerms memory g;
        (g.max, g.maxUses) = (type(uint128).max, 100);
        for (uint256 i; i < 2; ++i) {
            vm.prank(ownerA);
            IGovernance(x.t).setGrant(GovernanceBits.FREEZE, nid(wallet), g, EnvKit.codeUidOf(x.t));
            if (i == 0) vm.warp(block.timestamp + 1 days);
        }
        assertTrue(IGovernance(x.t).hasRole(GovernanceBits.FREEZE, nid(wallet)), "the wallet holds bit 5");
    }

    function _pinExclusion(bytes32 h, uint64 n, bytes32 ref, PqzPoolDigest[] memory path, bytes32 cu)
        internal
        override
    {
        (cntOn, cntA, cntP) = (true, 0, IPqzPool(x.t).poolAssocStep() == 1 ? 2 : 1);
        if (h == keccak256("poolExclude")) {
            _rowFrom(_key("poolExclude", x.name), issuer, x.t, abi.encodeCall(IPqzPool.poolExclude, (n, ref, path, cu)));
        } else {
            string memory v = string.concat("pqzpool1271_", vm.replace(x.name, "-", "_"));
            uint256 snap = vm.snapshotState();
            _useLane();
            _rowFrom(string.concat(PRE, "used_", v), SENDER, address(router), _relayed(n, ref, path, cu));
            vm.revertToState(snap);
            uint256 s0 = vm.snapshotState();
            vm.prank(SENDER);
            (bool ok,) = address(router).call(_relayed(n, ref, path, cu));
            assertTrue(ok);
            Vm.Gas memory g = vm.lastCallGas();
            // a local across the revert (the test's own storage goes back with the state)
            uint256 fig = g.gasTotalUsed - 15_000 - _cdGas(_relayed(n, ref, path, cu)) + uint256(int256(g.gasStateUsed));
            vm.revertToState(s0);
            freshFigure = fig;
            assertGt(fig, 500_000, "the real token's exclusion (two or one op 13 PATH calls) in the fresh figure");
            _rowFrom(string.concat(PRE, "fresh_", v), SENDER, address(router), _relayed(n, ref, path, cu));
        }
        cntOn = false;
    }

    function _domain() internal view returns (bytes32) {
        (, string memory name, string memory version, uint256 chainId, address vc, bytes32 salt,) =
            router.eip712Domain();
        return
            keccak256(abi.encode(SALTED_DOMAIN, keccak256(bytes(name)), keccak256(bytes(version)), chainId, vc, salt));
    }

    /// The router calldata of the wallet's exclusion (the row's `depositNo`, `ref`, path and chain word), fee 0, signed by
    /// the wallet's owner over `UAPqzPoolExclude`'s digest.
    function _relayed(uint64 n, bytes32 ref, PqzPoolDigest[] memory path, bytes32 cu)
        internal
        view
        returns (bytes memory)
    {
        bytes32 from = nid(wallet);
        MetaTxLib.UAEnvelope memory e = MetaTxLib.UAEnvelope(
            from, XLANE, router.mtxNonce(from, XLANE), block.timestamp + 1 hours, 0, address(0), 0, address(0)
        );
        bytes32[] memory hs = new bytes32[](path.length);
        for (uint256 i; i < hs.length; ++i) {
            hs[i] = keccak256(abi.encode(keccak256("PqzPoolDigest(uint256 w0,uint256 w1)"), path[i].w0, path[i].w1));
        }
        bytes32 d = MessageHashUtils.toTypedDataHash(
            _domain(),
            keccak256(
                bytes.concat(
                    abi.encode(T.UA_PQZ_POOL_EXCLUDE, from, x.t),
                    abi.encode(n, ref, keccak256(abi.encodePacked(hs)), cu),
                    abi.encode(e.batch, e.nonce, e.validUntil, e.mode, address(0), e.fee, address(0))
                )
            )
        );
        IUARegistry.UASig memory a;
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(GWK, d);
        a.signature = abi.encodePacked(r, s, v);
        return abi.encodeCall(GovernanceRouter.mtxPqzPoolExclude, (e, x.t, n, ref, path, cu, a));
    }

    /// The lane's nonce slot set to 1 (a used lane: everything else the same).
    function _useLane() internal {
        vm.record();
        router.mtxNonce(nid(wallet), XLANE);
        (bytes32[] memory r,) = vm.accesses(address(router));
        vm.store(address(router), r[r.length - 1], bytes32(uint256(1)));
        assertEq(router.mtxNonce(nid(wallet), XLANE), 1, "the lane's nonce slot");
    }

    function _excludeRows(string memory name) internal {
        (exclOnly, mode) = (true, PIN);
        _script(name);
        // the SDK's table (`clients/scaas-sdk/gas/reference`, generated at the design set) quotes the relayed exclusion
        // from the real token's rows, never the stub's
        if (keccak256(bytes(PqzSet.NAME)) != keccak256("n2304-kmax4096")) return;
        string memory j = vm.readFile(
            string.concat(vm.projectRoot(), "/../../clients/scaas-sdk/gas/reference/GovernanceRouter.json")
        );
        uint256 m = vm.parseJsonUint(j, "$.base[?(@.entry == 'mtxPqzPoolExclude' && @.fresh == true)].measured");
        assertGe(m, freshFigure, "the table's fresh row: at least the real token's figure (not the stub's)");
    }

    /// `poolAssocStep() = 1`, the Cauchy `CHAIN_DERIVED` token (every pool set)
    function test_gas_mtxPqzPoolExclude_realToken() public {
        _excludeRows("k12-precompile-mds-chain-A1C1L0U1");
    }

    /// `poolAssocStep() = 2`, the Poseidon2 one (the design set)
    function test_gas_mtxPqzPoolExclude_realToken_step2() public {
        _excludeRows("k12-precompile-p2-chain-A1C1L0U1");
    }
}

/// pqz-pool L2 Task 26 Step 1 (PQP-0007, §10's fresh slots): the first-insert rows as the lazy rule leaves them, on an
/// `OFFCHAIN` token (the Solidity tree; synthetic entries, the verdicts the EOA verifier's over the set's largest proof of
/// the relation): each inserting entry (the public deposit, the public withdraw, step A) at index 0 (level 0's first use,
/// the ring and the counters fresh), at index 2 (level 0 written), at `2^20 − 1` (level 20's first use, the tree's state
/// set by `vm.store`) and at `2^32 − 1` (no frontier write). Step 2 and the merged hidden withdraw insert at index 0 and at
/// a written level in the scripts' rows (`PqzPoolGasTest`; the merged form is `PRECOMPILE` only). UNAUDITED.
contract PqzPoolFirstInsertGasTest is PqzPoolGasBase {
    uint8 internal constant E_PUB = 0;
    uint8 internal constant E_W = 1;
    uint8 internal constant E_A = 2;

    function _cd(address t, uint8 e, uint256 seed) internal returns (bytes memory) {
        if (e == E_PUB) {
            PqzPoolPublicDeposit memory p = _pub(t, D1, 0, seed);
            _give(t, alice, uint256(D1) * SCALE);
            return abi.encodeCall(IPqzPool.mtxPoolDepositPublic, (p, _pqAuth()));
        }
        if (e == E_W) {
            PqzPoolWithdraw memory w = _w(t, seed);
            bytes memory proof = _filler(_maxProof("WITHDRAW"));
            bytes memory st = IPqzPool(t).poolWithdrawStatement(w);
            return abi.encodeCall(IPqzPool.mtxPoolWithdraw, (w, proof, _verdict(t, IPqzPool(t).poolPsid(), st, proof)));
        }
        PqzPoolWithdrawStepA memory a = _sa(t, seed);
        bytes memory pa = _filler(_maxProof("WITHDRAW-COMMIT"));
        bytes memory sa = IPqzPool(t).poolStepAStatement(a);
        return abi.encodeCall(IPqzPool.mtxPoolWithdrawStepA, (a, pa, _verdict(t, IPqzPool(t).poolPsid(), sa, pa)));
    }

    function _ins(address t, uint8 e, uint256 seed, string memory key) internal {
        bytes memory cd = _cd(t, e, seed);
        if (bytes(key).length != 0) {
            _row(key, t, cd);
            return;
        }
        (bool ok, bytes memory ret) = t.call(cd);
        if (!ok) {
            assembly ("memory-safe") { revert(add(ret, 32), mload(ret)) }
        }
    }

    function _positions(uint8 e, string memory entry) internal {
        address t = _make(V(4, true, 0, ALL, false, false, false));
        _unmock();
        string memory k = string.concat("pqz_pool_", entry, "_firstInsert_");
        _ins(t, e, 100, string.concat(k, "index0"));
        _ins(t, e, 110, "");
        _ins(t, e, 120, string.concat(k, "levelWritten"));
        _setNext(t, 2 ** 20 - 1);
        _ins(t, e, 130, string.concat(k, "level20"));
        _setNext(t, 2 ** 32 - 1);
        _ins(t, e, 140, string.concat(k, "last"));
    }

    function test_gas_firstInsert_public() public {
        _positions(E_PUB, "mtxPoolDepositPublic");
    }

    function test_gas_firstInsert_withdraw() public {
        _positions(E_W, "mtxPoolWithdraw");
    }

    function test_gas_firstInsert_stepA() public {
        _positions(E_A, "mtxPoolWithdrawStepA");
    }
}

/// The Fable review's D-1 (PQP-0053, §10): the merged hidden withdraw's dearest shape at the design set, the auditor copy
/// (two legs), which the scripts' rows leave out there (their merged row is `A0C0L0U0`): a synthetic entry on a fresh
/// `PRECOMPILE` `CREATOR` token with the auditor (`A0C1L0U1`, n2048-kmax1024's pinned shape), the change at index 0
/// (`append-seq-0`'s op 13 row), the set's largest proof of the relation, op 10 accepted on exactly its input at the
/// stand-in's prices. Pinned as `pqz_pool_mtxPoolWithdrawHidden_k4_precompile_mds_all_A0C1L0U1` (`pool_ceilings.py`'s
/// two-leg `WITHDRAW-HIDDEN` work reads it); the same without the creator's memo, `..._A0C0L0U1`, is what a token of the default
/// pool configuration with an auditor runs. UNAUDITED.
contract PqzPoolMergedTwoLegGasTest is PqzPoolGasBase {
    function test_gas_mergedTwoLeg_auditor() public {
        _merged(V(4, false, 0, ALL, true, false, true));
    }

    function test_gas_mergedTwoLeg_auditorNoMemo() public {
        _merged(V(4, false, 0, ALL, false, false, true));
    }

    function _merged(V memory v) internal {
        vm.skip(!PqzSet.POOL_MERGED_WITHDRAW || keccak256(bytes(PqzSet.NAME)) != keccak256("n2304-kmax4096"));
        address t = _make(v);
        _unmock();
        _auditorReplaced(t);
        assertTrue(NormalPqzToken(t).auditorMode() != ZetherTypes.AuditorMode.NONE, "the auditor copy");
        MerkleRow memory r = _merkleRows(PqzSet.NAME, "append-seq", "mds")[0];
        pq.loadRow(r.input, r.output);
        PqzPoolWithdrawHidden memory w;
        w.chainUid = EnvKit.codeUidOf(t);
        w.token = t;
        w.root = _root(t);
        w.nullifier = _c(700);
        bytes memory ri = r.input;
        uint256 a;
        uint256 b;
        assembly ("memory-safe") {
            a := mload(add(ri, 64))
            b := mload(add(ri, 96))
        }
        (w.changeLeaf.w0, w.changeLeaf.w1) = (a, b);
        if (v.c) w.vMemo.w0 = _c(704).w0 & ~uint256(type(uint128).max); // the two lanes a memo has
        w.salt = bytes16(uint128(700));
        (w.recipient, w.fee, w.feeRecipient) = (bob, WFEE, _feeTo());
        w.validUntilBlock = uint64(_vub());
        PqzPoolOutput memory o;
        o.u = PqzCt.packMem(_blob(701, PqzCt.PK));
        o.vRecipient = PqzCt.packMem(_blob(702, PqzCt.V));
        o.vAuditor = PqzCt.packMem(_blob(703, PqzCt.V));
        bytes memory proof = _filler(_maxProof("WITHDRAW-HIDDEN"));
        bytes memory st = IPqzPool(t).poolWithdrawHiddenStatement(w, o);
        pq.accept(abi.encodePacked(uint8(10), uint32(st.length), st, proof));
        (cntOn, cntA, cntP) = (true, 1, 0);
        _row(
            _key("mtxPoolWithdrawHidden", _name(v)),
            t,
            abi.encodeCall(IPqzPool.mtxPoolWithdrawHidden, (w, o, proof, noVerdict()))
        );
        cntOn = false;
    }
}

/// The ragequits of a token of the default pool configuration (`ALL`, `NONE`, no link, Cauchy, `PRECOMPILE`) that its script leaves
/// out: the public payout with and without an auditor, the hidden one without. A synthetic exit of the script's deposit 0 as the
/// token's first spend, where the scripts have theirs (every slot of it new), the set's largest proof of the relation, op 12 accepted on exactly its input at the stand-in's prices. The payout is the
/// key's last word, since a script's run names none. UNAUDITED.
contract PqzPoolDefaultRagequitGasTest is PqzPoolScriptBase {
    function _exit(string memory name, uint8 payout) internal {
        vm.skip(keccak256(bytes(PqzSet.NAME)) != keccak256("n2304-kmax4096"));
        mode = QUIET;
        _open(name);
        for (uint256 k; k < 3; ++k) {
            _land(k); // the hidden deposit, its completion, the public deposit
        }
        PqzPoolDepositRecord memory d = IPqzPool(x.t).poolDeposit(0);
        PqzPoolRagequit memory q = _rq(x.t, 0, d.leafIndex, payout, 700);
        (q.depositor, q.keyVersion) = (d.depositor, 0);
        PqzPoolOutput memory o;
        if (payout == 2) o = _outR(701, x.a).o;
        bytes memory proof = _filler(_maxProof(payout == 1 ? "RAGEQUIT-PUB" : "RAGEQUIT-HID"));
        bytes memory st = IPqzPool(x.t).poolRagequitStatement(q, o);
        IPqzToken.PqzSignedVerdict memory y = _pv(x.t, 12, st, proof);
        (cntOn, cntA, cntP) = (true, 0, 0);
        _row(
            _key("mtxPoolRagequit", string.concat(name, payout == 1 ? "_public" : "_hidden")),
            x.t,
            abi.encodeCall(IPqzPool.mtxPoolRagequit, (q, o, proof, _pqAuth(), y))
        );
        cntOn = false;
    }

    function test_gas_defaultRagequit_public() public {
        _exit("k4-precompile-mds-all-A0C0L0U0", 1);
    }

    function test_gas_defaultRagequit_publicAudited() public {
        _exit("k4-precompile-mds-all-A0C0L0U1", 1);
    }

    function test_gas_defaultRagequit_hidden() public {
        _exit("k4-precompile-mds-all-A0C0L0U0", 2);
    }
}

/// The public withdraw's rows on a token without the creator's memo (`ragequitMode` `NONE`, C0), which the scripts' tokens leave
/// out at the design set: with and without an association root and the auditor link, under both hash matrices, on a `PRECOMPILE`
/// and an `OFFCHAIN` token (PQP-0118's columns; the SDK's quote of the entry, `clients/scaas-sdk/gas`). A synthetic entry on a
/// fresh token, the auditor on, its change at index 0 (the dearest insert), the set's largest proof of the relation, op 9
/// accepted on exactly its input at the stand-in's prices, the `OFFCHAIN` verdict signed. UNAUDITED.
contract PqzPoolPublicWithdrawGasTest is PqzPoolGasBase {
    function _withdraw(bool off, uint8 matrix) internal {
        vm.skip(keccak256(bytes(PqzSet.NAME)) != keccak256("n2304-kmax4096"));
        V[4] memory vs;
        address[4] memory ts;
        for (uint256 i; i < 4; ++i) {
            vs[i] = V(4, off, matrix, i & 2 != 0 ? NAMED : ALL, false, i & 1 != 0, true);
            ts[i] = _make(vs[i]);
        }
        _unmock(); // after every token: a creation reads the mocked answers
        for (uint256 i; i < 4; ++i) {
            uint256 fmp; // each row's memory released after it, as `PqzPoolScriptBase._from`
            assembly ("memory-safe") { fmp := mload(0x40) }
            uint256 snap = vm.snapshotState();
            (V memory v, address t) = (vs[i], ts[i]);
            PqzPoolWithdraw memory w = _w(t, 700);
            MerkleRow memory r = _merkleRows(PqzSet.NAME, "append-seq", matrix == 0 ? "mds" : "p2")[0];
            if (!off) {
                pq.loadRow(r.input, r.output);
                bytes memory ri = r.input;
                uint256 a;
                uint256 b;
                assembly ("memory-safe") {
                    a := mload(add(ri, 64))
                    b := mload(add(ri, 96))
                }
                (w.changeLeaf.w0, w.changeLeaf.w1) = (a, b);
            }
            if (v.l) (w.linkCommit, w.feeL) = (_c(705), FEEL);
            if (v.assoc == NAMED) {
                w.aspRoot = _c(706);
                IPqzPool(t)
                    .mtxPoolPostAspRoot(
                        PqzPoolAspRoot(EnvKit.codeUidOf(t), t, w.aspRoot, 0, 0, uint64(_vub())), _pqAuth()
                    );
            }
            bytes memory proof = _filler(_maxProof("WITHDRAW"));
            bytes memory st = IPqzPool(t).poolWithdrawStatement(w);
            IPqzToken.PqzSignedVerdict memory y = _pv(t, 9, st, proof);
            (cntOn, cntA, cntP, m13) = (true, off ? 0 : 1, 0, matrix);
            _row(_key("mtxPoolWithdraw", _name(v)), t, abi.encodeCall(IPqzPool.mtxPoolWithdraw, (w, proof, y)));
            vm.revertToState(snap);
            assembly ("memory-safe") { mstore(0x40, fmp) }
        }
    }

    function test_gas_publicWithdraw_precompile_mds() public {
        _withdraw(false, 0);
    }

    function test_gas_publicWithdraw_precompile_p2() public {
        _withdraw(false, 1);
    }

    function test_gas_publicWithdraw_offchain_mds() public {
        _withdraw(true, 0);
    }

    function test_gas_publicWithdraw_offchain_p2() public {
        _withdraw(true, 1);
    }
}
