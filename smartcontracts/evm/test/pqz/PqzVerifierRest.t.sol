// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {console2, Vm} from "forge-std/Test.sol";
import {PqzOffchainBase} from "./helpers/PqzOffchainBase.sol";
import {GasBurner, GasMeter, RegistryKindBurner, kindRows} from "./PqzStateGas.t.sol";
import {IUARegistry} from "../../src/ua/IUARegistry.sol";
import {IFactoryToken} from "../../src/factory/IFactoryToken.sol";
import {UAKinds} from "../../src/ua/UAKinds.sol";
import {NormalPqzToken} from "../../src/pqz/NormalPqzToken.sol";
import {WrappedPqzToken} from "../../src/pqz/WrappedPqzToken.sol";
import {IPqzToken, IPqzWrappedToken} from "../../src/pqz/IPqzToken.sol";
import {IConfidentialWrappedToken} from "../../src/confidential/IConfidentialToken.sol";
import {PqzCore} from "../../src/pqz/PqzCore.sol";
import {PqzCt} from "../../src/pqz/PqzCt.sol";
import {PqzSet} from "../../src/pqz/PqzSet.sol";
import {MetaTxLib} from "../../src/common/MetaTxLib.sol";
import {MtxDigest} from "../helpers/MtxDigest.sol";
import {MockERC20} from "../helpers/Mocks.sol";
import {PqzNamed} from "./helpers/PqzNamed.sol";
import {RestEntries} from "./helpers/RestEntries.sol";
import {PqzSecondAuditorKit} from "./helpers/PqzSecondAuditorKit.sol";
import {IPqzSecondAuditor} from "../../src/pqz/IPqzSecondAuditor.sol";

using PqzNamed for NormalPqzToken;
using PqzNamed for IPqzToken;

/// @notice The measurement of `REST` and `REST_FLOOR` (CTR-PQZ-0028's Change of 2026-12-16 (2), ruling R1, controller calls
///         T24c-1 (1), (3) and T24c-2)
///         over the token's verdict-carrying entries, at the set of the build: each entry of an `OFFCHAIN` token at its
///         smallest form (op 7 with one leg) and its dearest state variant (`proofStore` `LOG`, the auditor on, the opening
///         token's split proof where the entry carries the opening), the proof pseudo-random bytes of the set's largest
///         length (`test/vectors/pqz-gas/<set>.json`; the split proof `smartcontracts/vectors/pqz/<set>/proof_pqzl_split.json`),
///         relayed as a full transaction (`executeMetaTransaction`, an ECDSA envelope signer, fee 7) and measured cold under
///         `isolate` (`vm.lastCallGas`: intrinsic, calldata or the EIP-7976 floor, execution; EIP-8037 state gas apart), with a
///         native EOA verifier and the holder's ML-DSA-65 at 151,718 (`GasBurner`, the figure `PQZ_DEBIT_MIN_GAS` uses). Each
///         entry is logged `REST <set> | entry | regular | standard | floor | state`: regular = 15,000 + max(calldata 4 / 16
///         + execution, 64 per byte), standard and floor its two terms each with the 15,000 once. `PQZ_VERIFIER_REST_GAS`
///         is at least every standard term and `PQZ_VERIFIER_REST_FLOOR_GAS` every floor term; at the set without a pool
///         `PQZ_VERIFIER_REST_MEASURED_GAS` and `REST_FLOOR` each equal the largest rounded up to 1,000 and `REST` is the
///         measured part + the retention gap + the margin (CTR-PQZ-0028 "verifier-rest-parts"; where a pool exists its
///         entries, `test/pqz/pool/PqzPoolRest.t.sol`, are the costliest), the taxed payments' rows of `PqzTaxedRest.t.sol` among
///         them. UNAUDITED.
contract PqzVerifierRestTokenTest is PqzOffchainBase, PqzSecondAuditorKit, RestEntries {
    uint256 internal constant RKEY = 0xA11CE;
    address internal constant RELAYER = address(0x7E1A7E);
    bytes32 internal constant TO = bytes32(uint256(0xD00D));

    NormalPqzToken internal c3o; // offchain-token with the opening
    NormalPqzToken internal c3; // offchain-token without the opening
    WrappedPqzToken internal w3; // the wrapped kind, offchain-token without the opening
    uint256 internal maxReg;
    string internal maxRow;
    uint256 internal maxStd;
    uint256 internal maxFloor;
    GasMeter internal meter;
    /// controller call T24c-3's rows: the verdict's signature bytes (0: the native one) and the last row's state gas
    uint256 internal kindSig;
    uint256 internal lastState;
    uint256 internal lastReg;

    function setUp() public {
        vm.pauseGasMetering();
        meter = new GasMeter();
        _offStack();
        _releaseWrapped();
        pStore = PqzCore.LOG;
        c3o = _mk(true, "rest-c3o");
        cAud = carol; // `_scopedAll` gave it a key of the token's scope
        payee[0] = bob;
        c3 = _mk(false, "rest-c3");
        (vMode, vUA, vOwnKey, vOpening) = (PqzCore.OFFCHAIN, vA, true, false);
        w3 = _newWrapped("rest-w3");
        (vMode, vUA, vOwnKey, vOpening) = (0, bytes32(0), false, false);
        pStore = 0;
        NormalPqzToken[2] memory ts = [c3o, c3];
        for (uint256 i; i < 2; ++i) {
            _shieldOn(ts[i], alice, 100);
            _public(ts[i], vm.addr(RKEY), 1000);
        }
        MockERC20 u = MockERC20(w3.underlyings()[0]);
        u.mint(address(this), 200 * SCALE);
        u.approve(address(w3), 200 * SCALE);
        w3.mtxWrapShield(address(u), 100 * SCALE, alice);
        u.transfer(vm.addr(RKEY), 100 * SCALE);
        vm.startPrank(vm.addr(RKEY));
        u.approve(address(w3), 100 * SCALE);
        w3.wrap(address(u), 100 * SCALE);
        vm.stopPrank();
        vm.roll(block.number + 1);
        vm.resumeGasMetering();
    }

    function _mk(bool open, bytes32 s) internal returns (NormalPqzToken t) {
        (vMode, vUA, vOwnKey, vOpening) = (PqzCore.OFFCHAIN, vA, true, open);
        t = _newToken(s);
        (vMode, vUA, vOwnKey, vOpening) = (0, bytes32(0), false, false);
    }

    // ------------------------------------------------------------------ proofs and the envelope

    function _gasJson() internal view returns (string memory) {
        return vm.readFile(string.concat(vm.projectRoot(), "/test/vectors/pqz-gas/", PqzSet.NAME, ".json"));
    }

    /// The set's largest PQZL proof of `form` (`test/vectors/pqz-gas`).
    function _len(string memory form) internal view returns (uint256) {
        return vm.parseJsonUint(_gasJson(), string.concat(".pqzl['", form, "'].proof"));
    }

    /// The set's largest split proof (op 1 on an opening token, `PQZL_SPLIT_ID`), 0 without split vectors at this set.
    function _splitLen() internal view returns (uint256) {
        return _splitLen("proof_pqzl_split.json", 1);
    }

    /// The largest split proof of `op` in the set's vector file `file`, 0 without the file.
    function _splitLen(string memory file, uint256 op) internal view returns (uint256 n) {
        string memory p = string.concat(vm.projectRoot(), "/../vectors/pqz/", PqzSet.NAME, "/", file);
        if (!vm.exists(p)) return 0;
        string memory j = vm.readFile(p);
        for (uint256 i;; ++i) {
            string memory k = string.concat(".rows[", vm.toString(i), "]");
            if (!vm.keyExistsJson(j, k)) break;
            if (vm.parseJsonUint(j, string.concat(k, ".op")) != op) continue;
            string memory sp = string.concat(k, ".split");
            if (vm.keyExistsJson(j, sp) && vm.parseJsonUint(j, sp) == 0) continue;
            uint256 l = vm.parseJsonUint(j, string.concat(k, ".proof_bytes"));
            if (l > n) n = l;
        }
    }

    function _proof(uint256 n) internal pure returns (bytes memory p) {
        p = new bytes(n);
        for (uint256 i; i < n; i += 32) {
            bytes32 w = keccak256(abi.encode("proof", i));
            assembly ("memory-safe") { mstore(add(add(p, 32), i), w) }
        }
    }

    function _opening(uint256 seed) internal pure returns (IPqzToken.PqzOpening memory o) {
        (o.mlkemCt, o.x25519Eph, o.sealedSeed) =
        (_blob(seed, PqzCore.MLKEM_CT), keccak256(abi.encode("eph", seed)), _blob(seed + 1, PqzCore.SEALED_SEED));
    }

    function _env() internal view returns (MetaTxLib.MetaTransaction memory m) {
        (m.from, m.validUntil, m.mode, m.fee) = (vm.addr(RKEY), block.timestamp + 1 hours, MetaTxLib.MODE_FEE_FIXED, 7);
    }

    /// The statement binding of the relayed call (`executeMetaTransaction`'s, as a client computes it).
    function _b(address t) internal view returns (bytes32) {
        return _addrBinding(NormalPqzToken(t), _env());
    }

    /// `data` on `t` relayed as a full transaction, measured cold: its regular gas (`reg`: 15,000 intrinsic + max(calldata
    /// 4 / 16 + execution, the EIP-7976 floor 64 per byte)), and its two terms apart: `std` = 15,000 + calldata 4 / 16 +
    /// execution (`GasMeter`, its state gas taken out; the callee cold, 2,600 over the chain's warm `to`) and `floor` =
    /// 15,000 + 64 per byte.
    function _relayed(address t, bytes memory data, string memory row) internal returns (uint256 reg) {
        bytes memory call = _envelope(t, data);
        uint256 st;
        (reg, st) = _isolated(t, call);
        (lastState, lastReg) = (st, reg);
        (uint256 std, uint256 floor) = _terms(t, call);
        assertApproxEqAbs(
            reg, std > floor ? std : floor, 5_000, "regular = max(standard, floor), the meter's cold call apart"
        );
        _saw(bytes4(data));
        if (std > maxStd) maxStd = std;
        if (floor > maxFloor) maxFloor = floor;
        console2.log(
            string.concat(
                "REST ",
                PqzSet.NAME,
                " | ",
                row,
                " | regular ",
                vm.toString(reg),
                " | standard ",
                vm.toString(std),
                " | floor ",
                vm.toString(floor),
                " | state ",
                vm.toString(st)
            )
        );
        if (reg > maxReg) (maxReg, maxRow) = (reg, row);
    }

    function _envelope(address t, bytes memory data) internal view returns (bytes memory) {
        MetaTxLib.MetaTransaction memory m = _env();
        m.data = data;
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(RKEY, MtxDigest.metaTx(t, m));
        return abi.encodeWithSignature(
            "executeMetaTransaction((address,bytes,uint256,uint256,uint256,uint32,address,uint256,address),bytes)",
            m,
            abi.encodePacked(r, s, v)
        );
    }

    /// The relayer's transaction, isolated, the holder's ML-DSA-65 at 151,718: its regular and its state gas.
    function _isolated(address t, bytes memory call) internal returns (uint256 reg, uint256 st) {
        uint256 snap = vm.snapshotState();
        vm.clearMockedCalls();
        vm.etch(ML65, address(new GasBurner(151_718 - 2_900)).code);
        vm.recordLogs();
        vm.prank(RELAYER);
        (bool ok, bytes memory ret) = t.call(call);
        if (!ok) {
            assembly ("memory-safe") { revert(add(ret, 32), mload(ret)) }
        }
        Vm.Gas memory g = vm.lastCallGas();
        (reg, st) = (g.gasTotalUsed, uint256(int256(g.gasStateUsed)));
        assertEq(_verified(t), 1, "the verdict checked once");
        vm.revertToState(snap);
    }

    /// The two terms of the regular gas: 15,000 + calldata 4 / 16 + execution (`GasMeter`, its state gas out), and the
    /// EIP-7976 floor 15,000 + 64 per byte.
    function _terms(address t, bytes memory call) internal returns (uint256 std, uint256 floor) {
        uint256 snap = vm.snapshotState();
        vm.clearMockedCalls();
        vm.etch(ML65, address(new GasBurner(151_718 - 2_900)).code);
        uint256 exec = meter.measure(t, call) - uint256(int256(vm.lastCallGas().gasStateUsed));
        vm.revertToState(snap);
        uint256 zeros;
        for (uint256 i; i < call.length; ++i) {
            if (call[i] == 0) ++zeros;
        }
        (std, floor) = (15_000 + 4 * zeros + 16 * (call.length - zeros) + exec, 15_000 + 64 * call.length);
    }

    /// The `PqzVerified` events `t` emitted in the recorded call.
    function _verified(address t) internal returns (uint256 n) {
        Vm.Log[] memory ls = vm.getRecordedLogs();
        for (uint256 i; i < ls.length; ++i) {
            if (ls[i].emitter == t && ls[i].topics[0] == IPqzToken.PqzVerified.selector) ++n;
        }
    }

    // ------------------------------------------------------------------ the entries

    /// Op 1 (`single`, `compact`) of alice to bob on the opening token: the split proof and both openings.
    function _single(bool compact) internal {
        NormalPqzToken t = c3o;
        IPqzToken.PqzTransferArgs memory a = _ts(
            _payload(
                t.pqzAccount(alice, 0).pendingCount,
                0,
                alice,
                bob,
                bytes32(0),
                _out(61, true),
                compact ? _memo() : bytes("")
            )
        );
        (a.uFrom, a.openingTo, a.openingAuditor) = (_blob(68, PqzCt.PK), _opening(61), _opening(64));
        uint256 n = _splitLen();
        if (n == 0) n = _len("TRANSFER"); // no split vectors at this set: the plain transfer's length, logged so
        bytes memory proof = _proof(n);
        IPqzToken.PqzSignedVerdict memory sv =
            _sign(t, VKEY, _verdict(t, t.transferSingleStatement(a, _b(address(t))), proof));
        if (kindSig != 0) sv.sig.signature = new bytes(kindSig);
        bytes memory data = compact
            ? abi.encodeCall(
                IPqzToken.mtxConfidentialTransferSingleCompact,
                (a, PqzNamed.aud(address(t), a), 0, 0, proof, _pqAuth(), "", sv)
            )
            : abi.encodeCall(
                IPqzToken.mtxConfidentialTransferSingle,
                (a, PqzNamed.aud(address(t), a), 0, 0, proof, _pqAuth(), "", sv)
            );
        _relayed(
            address(t),
            data,
            string.concat(
                compact ? "op 1 single compact" : "op 1 single", ", opening, auditor on, proof ", vm.toString(n)
            )
        );
    }

    /// Op 18, the transfer with the payer's second auditor (SAU-0030), one leg of alice to bob on the opening token: the split
    /// proof, both auditors, three openings and a reference.
    function _singleC() internal {
        NormalPqzToken t = c3o;
        Pay memory p = _payC(address(t), alice, 1, true, HASH, 71);
        uint256 n = _splitLen("proof_pqzl_aud2.json", 18);
        if (n == 0) n = _len("TRANSFER"); // no vectors of the op at this set: the plain transfer's length, logged so
        bytes memory proof = _proof(n);
        IPqzSecondAuditor s = _second(address(t));
        IPqzToken.PqzVerdict memory v =
            _verdict(t, s.transferSecondAuditorStatement(p.t, p.a, "", _b(address(t))), proof);
        v.proofSystemId = s.secondAuditorPsid();
        _relayed(
            address(t),
            abi.encodeCall(s.mtxConfidentialTransferSecondAuditor, (p.t, p.a, proof, _pqAuth(), "", _sign(t, VKEY, v))),
            string.concat("op 18 one leg, opening, both auditors, proof ", vm.toString(n))
        );
    }

    /// Op 7 with one leg (`multi`, `compact`) of alice to bob on the token without the opening.
    function _multi(bool compact) internal {
        NormalPqzToken t = c3;
        bytes32[] memory legs = new bytes32[](1);
        legs[0] = bob;
        bytes memory memo = compact ? bytes.concat(salt, _slice(_blob(0x3e31, 352), 0, 2 + 40)) : bytes("");
        IPqzToken.PqzMultiArgs memory m = _ms(
            _mpayload(
                t.pqzAccount(alice, 0).pendingCount, 0, alice, bytes32(0), legs, _blob(13, _outLen(1, true)), memo
            )
        );
        uint256 n = _len("M1-on");
        bytes memory proof = _proof(n);
        IPqzToken.PqzSignedVerdict memory sv =
            _sign(t, VKEY, _verdict(t, t.transferStatement(m, _b(address(t))), proof));
        bytes memory data = compact
            ? abi.encodeCall(
                IPqzToken.mtxConfidentialTransferCompact,
                (m, PqzNamed.aud(address(t), m), 0, 0, proof, _pqAuth(), "", sv)
            )
            : abi.encodeCall(
                IPqzToken.mtxConfidentialTransfer, (m, PqzNamed.aud(address(t), m), 0, 0, proof, _pqAuth(), "", sv)
            );
        _relayed(
            address(t),
            data,
            string.concat(compact ? "op 7 compact" : "op 7", ", one leg, auditor on, proof ", vm.toString(n))
        );
    }

    function _burnArgs(NormalPqzToken t) internal view returns (IPqzToken.PqzBurnArgs memory) {
        return _bs(
            bytes.concat(
                abi.encode(t.pqzAccount(alice, 0).pendingCount, block.number + 50, uint256(0), alice, bytes32(0)),
                _blob(14, PqzCt.CT)
            )
        );
    }

    /// The unshield of 5 to an address.
    function _unshield() internal {
        NormalPqzToken t = c3;
        IPqzToken.PqzBurnArgs memory b = _burnArgs(t);
        uint256 n = _len("BURN");
        bytes memory proof = _proof(n);
        IPqzToken.PqzSignedVerdict memory sv =
            _sign(t, VKEY, _verdict(t, t.burnStatement(b, 5, TO, _b(address(t))), proof));
        _relayed(
            address(t),
            abi.encodeCall(IPqzToken.mtxUnshield, (b, 5, TO, proof, _pqAuth(), "", sv)),
            string.concat("unshield to an address, proof ", vm.toString(n))
        );
    }

    /// The wrapped kind's unshield-unwrap of 10 to an address.
    function _unwrap() internal {
        NormalPqzToken t = NormalPqzToken(address(w3));
        IPqzToken.PqzBurnArgs memory b = _burnArgs(t);
        IConfidentialWrappedToken.Unwrap memory x =
            IConfidentialWrappedToken.Unwrap(w3.underlyings()[0], TO, 10, 10 * SCALE);
        uint256 n = _len("BURN");
        bytes memory proof = _proof(n);
        IPqzToken.PqzSignedVerdict memory sv =
            _sign(t, VKEY, _verdict(t, w3.unshieldUnwrapStatement(b, x, _b(address(t))), proof));
        _relayed(
            address(t),
            abi.encodeCall(IPqzWrappedToken.mtxUnshieldUnwrap, (b, x, proof, _pqAuth(), "", sv)),
            string.concat("unshield-unwrap to an address, proof ", vm.toString(n))
        );
    }

    /// Set-sensitive: `REST` at least each token entry's full relayed regular gas; at the set without a pool, its measured part
    /// equal to the largest rounded up to 1,000 and `REST` that + the retention gap + the margin.
    function test_offchainRest_isTheCostliestVerdictEntry() public {
        _single(false);
        _single(true);
        _multi(false);
        _multi(true);
        _singleC();
        _unshield();
        _unwrap();
        _sawAll(BY_TOKEN);
        (uint256 rest, uint256 restFloor) = (PqzSet.PQZ_VERIFIER_REST_GAS, PqzSet.PQZ_VERIFIER_REST_FLOOR_GAS);
        console2.log(string.concat("REST ", PqzSet.NAME, " | the costliest token entry: ", maxRow), maxReg);
        console2.log(
            string.concat("REST ", PqzSet.NAME, " | token entries: largest standard / largest floor"), maxStd, maxFloor
        );
        assertGe(rest, maxStd, "PQZ_VERIFIER_REST_GAS: at least every token entry's standard term");
        assertGe(restFloor, maxFloor, "set.toml verifier_rest_floor_gas: at least every token entry's floor term");
        if (!PqzSet.HAS_POOL) {
            (uint256 std, uint256 floor) = _taxedRest(); // the taxed payments' (`PqzTaxedRest.t.sol`)
            if (std > maxStd) maxStd = std;
            if (floor > maxFloor) maxFloor = floor;
            // the measured terms rounded up to 1,000, nothing added (the 5,000 above is the decomposition's check only)
            assertEq(
                PqzSet.PQZ_VERIFIER_REST_MEASURED_GAS,
                (maxStd + 999) / 1_000 * 1_000,
                "REST's measured part: the largest standard term rounded up to 1,000"
            );
            assertEq(
                rest,
                PqzSet.PQZ_VERIFIER_REST_MEASURED_GAS + PqzSet.PQZ_VERIFIER_RETENTION_GAS
                    + PqzSet.PQZ_VERIFIER_REST_MARGIN_GAS,
                "REST: measured + retention + margin"
            );
            assertEq(
                restFloor, (maxFloor + 999) / 1_000 * 1_000, "REST_FLOOR: the largest floor term rounded up to 1,000"
            );
        }
    }

    // ------------------------------------------------------------------ controller call T24c-3: the rows per verifier kind

    /// The registry's check of the native verdict signature, measured alone (the registry cold: an upper bound of the
    /// lookup a kind's check adds to its verifier's work).
    function _nativeCheck(NormalPqzToken t) internal returns (uint256 n) {
        IPqzToken.PqzVerdict memory v = _verdict(t, hex"01", hex"02");
        IPqzToken.PqzSignedVerdict memory sv = _sign(t, VKEY, v);
        bytes memory cd = abi.encodeCall(
            IUARegistry.requireAuthorized,
            (t.pqzVerifyConfig().verifier, UAKinds.PURPOSE_PQZ_VERDICT, _verdictDigest(address(t), v), sv.sig)
        );
        uint256 s = vm.snapshotState();
        n = meter.measure(IFactoryToken(address(t)).chainEnv().registry, cd);
        vm.revertToState(s);
    }

    /// The registry of `t` answering the verifier at `w` and, if `hw` is set, the holder (`alice`) at `hw`.
    function _kindRegistry(NormalPqzToken t, uint256 w, uint256 hw) internal {
        address r = IFactoryToken(address(t)).chainEnv().registry;
        address impl = address(uint160(uint256(keccak256("T24c-3 registry copy"))));
        vm.etch(impl, r.code);
        vm.etch(
            r,
            address(new RegistryKindBurner(impl, t.pqzVerifyConfig().verifier, w, hw == 0 ? bytes32(0) : alice, hw))
            .code
        );
    }

    /// Controller call T24c-3: op 1 compact on the opening token (the OFFCHAIN debit), relayed, with a verdict of each
    /// verifier kind, the kind's check at its deployed cap plus the native lookup, the signature its largest; and the
    /// three-signature rows (the holder's check in Solidity at its kind's cap in place of 151,718). Upper bounds,
    /// measured; logged `KIND <set> | ...` for the run file. A row over 2^24 is logged `OVER`: a kind the set's bound
    /// refuses (`test_verifierBound_thisSet`) cannot be set, so its row is the refusal's reason, not a finding.
    function test_offchainRest_perVerifierKind() public {
        uint256 n = _nativeCheck(c3o);
        (string[6] memory names, uint256[6] memory w, uint256[6] memory a) = kindRows();
        for (uint256 i; i < 6; ++i) {
            uint256 s = vm.snapshotState();
            _kindRegistry(c3o, w[i] + n, 0);
            kindSig = a[i];
            _single(true);
            _kindLog("op 1 compact, opening (the OFFCHAIN debit)", "", names[i]);
            vm.revertToState(s);
        }
        // three signatures: holder mldsa65 cache or fndsa512 (index 4, 0) x verifier fndsa512 or slhdsa128s (index 0, 2)
        uint256[2] memory hs = [uint256(4), 0];
        uint256[2] memory vs = [uint256(0), 2];
        for (uint256 h; h < 2; ++h) {
            for (uint256 v; v < 2; ++v) {
                uint256 s = vm.snapshotState();
                _kindRegistry(c3o, w[vs[v]] + n, w[hs[h]] + n);
                kindSig = a[vs[v]];
                _single(true);
                _kindLog("three signatures, op 1 compact, opening", names[hs[h]], names[vs[v]]);
                vm.revertToState(s);
            }
        }
        kindSig = 0;
    }

    function _kindLog(string memory entry, string memory holder, string memory verifier) internal view {
        console2.log(
            string.concat(
                "KIND ",
                PqzSet.NAME,
                " | ",
                entry,
                bytes(holder).length == 0 ? "" : string.concat(" | holder ", holder),
                " | ",
                verifier,
                " | regular ",
                vm.toString(lastReg),
                " | state ",
                vm.toString(lastState),
                lastReg <= 1 << 24 ? " | fits" : " | OVER"
            )
        );
    }
}
