// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {MessageHashUtils} from "@openzeppelin/contracts/utils/cryptography/MessageHashUtils.sol";
import {PqzSet} from "../../../src/pqz/PqzSet.sol";
import {PqzCore} from "../../../src/pqz/PqzCore.sol";
import {PqzSafety} from "../../../src/pqz/PqzSafety.sol";
import {IPqzToken} from "../../../src/pqz/IPqzToken.sol";
import {NormalPqzToken} from "../../../src/pqz/NormalPqzToken.sol";
import {IUARegistry} from "../../../src/ua/IUARegistry.sol";
import {UAKinds} from "../../../src/ua/UAKinds.sol";
import {ZetherTypes} from "../../../src/zether/ZetherTypes.sol";
import {PqzPoolStmtLib} from "../../../src/pqz/pool/PqzPoolStmtLib.sol";
import {PqzPoolStore} from "../../../src/pqz/pool/PqzPoolStore.sol";
import {EnvKit} from "../../helpers/EnvKit.sol";
import {nid} from "../../helpers/Ids.sol";
import {noVerdict} from "../helpers/PqzVerdicts.sol";
import {PqzOffchainBase} from "../helpers/PqzOffchainBase.sol";
import {PqzPoolPrecompile, PqzPoolPrecompileKit} from "./PqzPoolPrecompile.sol";
import {PqzPoolLayerHarness} from "./PqzPoolLayerHarness.sol";
import {PqzNamed} from "../helpers/PqzNamed.sol";

using PqzNamed for NormalPqzToken;
using PqzNamed for IPqzToken;

/// @dev The pool layer's verification paths behind a clone with a chain env: the stored parts each test sets.
contract PqzPoolVerifyHarness is PqzPoolLayerHarness {
    function setPool(bytes32 poolPsid, bytes32 ownPsid, address pqz) external {
        PqzPoolStore.layout().psid = poolPsid;
        (PqzCore.$().psid, PqzCore.$().pqz) = (ownPsid, pqz);
    }

    function setOptions(uint8 associationMode, uint8 ragequitMode, bool auditorLink, ZetherTypes.AuditorMode m)
        external
    {
        PqzPoolStore.Layout storage l = PqzPoolStore.layout();
        (l.config.associationMode, l.config.ragequitMode, l.config.auditorLink) =
        (associationMode, ragequitMode, auditorLink);
        PqzCore.$().auditorMode = m;
    }

    function setMode(uint8 mode) external {
        PqzCore.$().pqzVerifyMode = mode;
    }

    /// `OFFCHAIN` with verifier `v` (its shape stored as `init` stores it) at epoch `epoch`
    function setOffchain(bytes32 v, uint32 epoch) external {
        PqzCore.PqzStorage storage s = PqzCore.$();
        (s.pqzVerifyMode, s.pqzVerifierUA, s.pqzVerifierEpoch) = (PqzCore.OFFCHAIN, v, epoch);
        s.pqzVerifierShape = PqzCore.verifierShape(_envOf(0).registry, v, false);
    }

    function verify(uint8 op, bytes memory statement, bytes calldata proof, IPqzToken.PqzSignedVerdict calldata v)
        external
    {
        _poolVerify(op, statement, proof, v);
    }

    function header(bytes32 opTag_, bytes32 ctx) external view returns (bytes memory) {
        return PqzPoolStmtLib.header(opTag_, ctx);
    }

    function opTag(uint8 rel) external view returns (bytes32) {
        return PqzPoolStmtLib.opTag(rel);
    }

    function separator() external view returns (bytes32) {
        return _envOf(0).domainSeparator;
    }
}

/// @notice The registry's `requireAuthorized` for the verdict tests: a signature is accepted iff it is
///         `abi.encode(ua, purpose, digest)` (so the token's digest, and with it every verdict field, is what is checked).
contract VerdictRegistry {
    function requireAuthorized(bytes32 ua, bytes32 purposeTag, bytes32 digest, IUARegistry.UASig calldata auth)
        external
        pure
    {
        require(keccak256(auth.signature) == keccak256(abi.encode(ua, purposeTag, digest)), "refused");
    }
}

/// @notice pqz-pool L2 Task 9 (PQP-0040, PQP-0041, PQP-0060, PQP-0061): the header, the opTags, and the two
///         verification paths of a pool proof, on the pool layer behind a clone with a chain env. UNAUDITED.
contract PqzPoolVerifyTest is Test, PqzPoolPrecompileKit {
    bytes32 internal constant UID = bytes32(uint256(0x7007));
    bytes32 internal constant PQZL_ID = bytes32(uint256(0x1d)); // the token's own (op 1) id in the harness
    bytes internal constant PROOF = hex"c0ffee";
    bytes32 internal immutable VERIFIER = nid(address(0xA11CE)); // a native id: its shape needs no registry read

    PqzPoolVerifyHarness internal h;
    PqzPoolPrecompile internal pqz;
    VerdictRegistry internal reg;
    bytes internal st;

    function setUp() public {
        if (!PqzSet.HAS_POOL) vm.skip(true);
        reg = new VerdictRegistry();
        h = PqzPoolVerifyHarness(
            EnvKit.clone(address(new PqzPoolVerifyHarness()), EnvKit.env(UID, address(reg), address(0), false))
        );
        h.setPool(PqzSet.PQZH_POOL_ID_MDS, PQZL_ID, PqzSafety.PQZ);
        pqz = _standIn();
        st = bytes.concat(h.header(PqzPoolStmtLib.NOTE_IN_C0, bytes32(uint256(0xC7))), new bytes(64));
    }

    function _input(uint8 op, bytes memory s, bytes memory proof) internal pure returns (bytes memory) {
        return bytes.concat(bytes1(op), bytes4(uint32(s.length)), s, proof);
    }

    // ---------------------------------------------------------------- opTags (PQP-0041)

    string[8] internal NAMES = [
        "NOTE-IN", "WITHDRAW", "WITHDRAW-COMMIT", "WITHDRAW-HIDDEN", "NOTE-OUT", "RAGEQUIT-PUB", "RAGEQUIT-HID", "LINK"
    ];
    // the letters each relation varies on, bits A 8, C 4, L 2, U 1
    uint8[8] internal VARY = [4, 14, 14, 5, 1, 4, 5, 0];

    function _preimage(uint8 rel, uint8 f) internal view returns (string memory) {
        f &= VARY[rel];
        return string.concat(
            "SCAAS-PQZ-OP-POOL-",
            NAMES[rel],
            f & 8 != 0 ? "-A1" : "-A0",
            f & 4 != 0 ? "C1" : "C0",
            f & 2 != 0 ? "L1" : "L0",
            f & 1 != 0 ? "U1" : "U0",
            "-V1"
        );
    }

    /// Every constant from its preimage, under every letter combination (letters a relation does not vary on ignored),
    /// through the pure table and through the token's options (`opTag`); 31 distinct tags; each equal to `stmts.json`'s
    /// rows (L0's builder).
    function test_opTags_rows() public {
        bytes32[] memory seen = new bytes32[](128);
        uint256 n;
        for (uint8 rel; rel < 8; ++rel) {
            for (uint8 f; f < 16; ++f) {
                bytes32 want = keccak256(bytes(_preimage(rel, f)));
                (bool a, bool c, bool l, bool u) = (f & 8 != 0, f & 4 != 0, f & 2 != 0, f & 1 != 0);
                assertEq(PqzPoolStmtLib.tagOf(rel, a, c, l, u), want, _preimage(rel, f));
                h.setOptions(a ? 1 : 0, c ? 1 : 0, l, u ? ZetherTypes.AuditorMode.FULL : ZetherTypes.AuditorMode.NONE);
                assertEq(h.opTag(rel), want, string.concat("opTag(): ", _preimage(rel, f)));
                bool dup;
                for (uint256 i; i < n; ++i) {
                    if (seen[i] == want) dup = true;
                }
                if (!dup) seen[n++] = want;
            }
        }
        assertEq(n, 31, "PQP-0041's closed list");
        // OPTIONAL is U1 too
        h.setOptions(0, 0, false, ZetherTypes.AuditorMode.OPTIONAL);
        assertEq(h.opTag(PqzPoolStmtLib.NOTE_OUT), PqzPoolStmtLib.NOTE_OUT_U1, "OPTIONAL: U1");
        string memory j = _stmts();
        string[] memory rels = abi.decode(vm.parseJson(j, ".rows[*].relation"), (string[]));
        string[] memory flags = abi.decode(vm.parseJson(j, ".rows[*].flags"), (string[]));
        bytes32[] memory tags = abi.decode(vm.parseJson(j, ".rows[*].opTag"), (bytes32[]));
        assertEq(tags.length - _taxed(rels), 62, "stmts.json: 31 variants, two matrices");
        for (uint256 i; i < tags.length; ++i) {
            if (_isTaxed(rels[i])) continue; // op 17's rows: the pool tax contract's tests (PPX)
            uint8 rel = _rel(rels[i]);
            bytes memory fl = bytes(flags[i]);
            uint8 f = (fl[1] == "1" ? 8 : 0) | (fl[3] == "1" ? 4 : 0) | (fl[5] == "1" ? 2 : 0) | (fl[7] == "1" ? 1 : 0);
            assertEq(
                PqzPoolStmtLib.tagOf(rel, f & 8 != 0, f & 4 != 0, f & 2 != 0, f & 1 != 0),
                tags[i],
                string.concat(rels[i], "-", flags[i])
            );
        }
    }

    function _rel(string memory name) internal view returns (uint8) {
        for (uint8 r; r < 8; ++r) {
            if (keccak256(bytes(NAMES[r])) == keccak256(bytes(name))) return r;
        }
        revert(string.concat("unknown relation ", name));
    }

    /// op 17 (the taxed pool payment) adds NOTE-OUT-TAX* rows to stmts.json; this file pins the 31 untaxed variants.
    function _isTaxed(string memory name) internal pure returns (bool) {
        bytes memory b = bytes(name);
        bytes memory t = bytes("NOTE-OUT-TAX");
        if (b.length < t.length) return false;
        for (uint256 i; i < t.length; ++i) {
            if (b[i] != t[i]) return false;
        }
        return true;
    }

    function _taxed(string[] memory rels) internal pure returns (uint256 n) {
        for (uint256 i; i < rels.length; ++i) {
            if (_isTaxed(rels[i])) ++n;
        }
    }

    function _stmts() internal view returns (string memory) {
        return vm.readFile(string.concat(vm.projectRoot(), "/../vectors/pqz-pool/", PqzSet.NAME, "/stmts.json"));
    }

    function test_unknownRelation_reverts() public {
        vm.expectRevert(abi.encodeWithSelector(PqzPoolStmtLib.UnknownRelation.selector, uint8(8)));
        h.opTag(8);
    }

    // ---------------------------------------------------------------- the header (PQP-0040)

    /// The header of every `stmts.json` row, built by the token placed at the row's token (0x11…) with the row's
    /// `chainUid` (7…) and `psid`: offsets 0, 32, 96, 128, 160 the row's words. Offset 64 is the chain id, which forge
    /// cannot set to L0's fixed word (1…, above 2^64): it is the live `block.chainid` here, and the row's word is checked to
    /// be L0's fixed one at the same offset.
    function test_header_rows() public {
        address at = address(0x1111111111111111111111111111111111111111);
        bytes32 uid7 = 0x0707070707070707070707070707070707070707070707070707070707070707;
        address c = EnvKit.clone(address(new PqzPoolVerifyHarness()), EnvKit.env(uid7, address(reg), address(0), false));
        vm.etch(at, c.code);
        PqzPoolVerifyHarness t = PqzPoolVerifyHarness(at);
        string memory j = _stmts();
        bytes[] memory rows = abi.decode(vm.parseJson(j, ".rows[*].stmt"), (bytes[]));
        bytes32[] memory psids = abi.decode(vm.parseJson(j, ".rows[*].psid"), (bytes32[]));
        bytes32[] memory ctxs = abi.decode(vm.parseJson(j, ".rows[*].ctx"), (bytes32[]));
        bytes32[] memory tags = abi.decode(vm.parseJson(j, ".rows[*].opTag"), (bytes32[]));
        string[] memory rels = abi.decode(vm.parseJson(j, ".rows[*].relation"), (string[]));
        assertEq(rows.length - _taxed(rels), 62);
        for (uint256 i; i < rows.length; ++i) {
            if (_isTaxed(rels[i])) continue; // op 17's rows: the pool tax contract's tests (PPX)
            t.setPool(psids[i], PQZL_ID, PqzSafety.PQZ);
            bytes memory hd = t.header(tags[i], ctxs[i]);
            assertEq(hd.length, 192, "192 bytes");
            for (uint256 w; w < 6; ++w) {
                bytes32 got = _word(hd, w);
                bytes32 row = _word(rows[i], w);
                if (w == 2) {
                    assertEq(got, bytes32(block.chainid), "offset 64: chainId");
                    assertEq(row, bytes32(0x0101010101010101010101010101010101010101010101010101010101010101), "L0's");
                } else {
                    assertEq(got, row, string.concat("row ", vm.toString(i), " offset ", vm.toString(w * 32)));
                }
            }
        }
    }

    function _word(bytes memory b, uint256 w) internal pure returns (bytes32 x) {
        assembly ("memory-safe") {
            x := mload(add(add(b, 32), shl(5, w)))
        }
    }

    /// The live words: `poolPsid`, `block.chainid`, the token, its env's `chainUid`.
    function test_header_liveWords() public {
        vm.chainId(22779);
        bytes memory hd = h.header(bytes32(uint256(1)), bytes32(uint256(2)));
        assertEq(
            hd, abi.encode(bytes32(uint256(1)), PqzSet.PQZH_POOL_ID_MDS, uint256(22779), address(h), UID, uint256(2))
        );
    }

    // ---------------------------------------------------------------- PRECOMPILE (PQP-0060)

    function test_precompile_calledWithOpStatementProof() public {
        bytes memory input = _input(8, st, PROOF);
        pqz.accept(input);
        vm.expectCall(PqzSafety.PQZ, input, 1);
        h.verify(8, st, PROOF, noVerdict());
    }

    function test_precompile_otherOp_isAnotherInput() public {
        pqz.accept(_input(8, st, PROOF));
        vm.expectRevert(IPqzToken.ProofRejected.selector);
        h.verify(9, st, PROOF, noVerdict());
    }

    function test_precompile_zeroWord_reverts() public {
        // not in the accept set: the stand-in answers …00
        vm.expectRevert(IPqzToken.ProofRejected.selector);
        h.verify(8, st, PROOF, noVerdict());
        // accepted, then the zero word configured for that input
        bytes memory input = _input(8, st, PROOF);
        pqz.accept(input);
        h.verify(8, st, PROOF, noVerdict()); // the control
        pqz.setNegative(input, 2, 0);
        vm.expectRevert(IPqzToken.ProofRejected.selector);
        h.verify(8, st, PROOF, noVerdict());
    }

    /// Only the word 1 is a valid proof (PQP-0050: `…01`); any other word is `ProofRejected()`; an answer that is no word,
    /// or a failed call, is no verdict (`UAVerifyGas`, as op 1: whoever sets the gas must not choose the answer).
    function test_precompile_nonWordAnswer_reverts() public {
        bytes memory input = _input(8, st, PROOF);
        pqz.accept(input);
        uint256[3] memory words = [uint256(2), 0x0100, type(uint256).max];
        for (uint256 i; i < 3; ++i) {
            pqz.setNegative(input, 4, words[i]);
            vm.expectRevert(IPqzToken.ProofRejected.selector);
            h.verify(8, st, PROOF, noVerdict());
        }
        uint256[3] memory lens = [uint256(0), 31, 64];
        for (uint256 i; i < 3; ++i) {
            pqz.setNegative(input, 3, lens[i]);
            vm.expectRevert(UAKinds.UAVerifyGas.selector);
            h.verify(8, st, PROOF, noVerdict());
        }
        pqz.setNegative(input, 1, 0);
        vm.expectRevert(UAKinds.UAVerifyGas.selector);
        h.verify(8, st, PROOF, noVerdict());
    }

    /// A `PRECOMPILE` token never reads `pqzVerdict` (CTR-PQZ-0029; op 1's `test_precompile_ignoresPqzVerdict`): the valid
    /// row lands with an empty verdict and with a populated one, writing nothing and logging nothing either way; a rejected
    /// proof is `ProofRejected()` with a populated verdict too; no `requireAuthorized` call.
    function test_precompileToken_nonEmptyVerdict_ignoredAsOp1Does() public {
        h.setOffchain(VERIFIER, 0); // a verifier stored: a populated verdict would pass the shape check
        h.setMode(PqzCore.PRECOMPILE);
        IPqzToken.PqzSignedVerdict memory full = _signed(_verdictOf(st, PROOF));
        IPqzToken.PqzSignedVerdict memory bad = _signed(_verdictOf(st, PROOF));
        bad.pqzVerdict.token = address(0xBAD);
        bad.sig.signature = hex"deadbeef";
        pqz.accept(_input(8, st, PROOF));
        vm.expectCall(address(reg), abi.encodeWithSelector(VerdictRegistry.requireAuthorized.selector), 0);
        IPqzToken.PqzSignedVerdict[3] memory vs = [noVerdict(), full, bad];
        for (uint256 i; i < 3; ++i) {
            vm.record();
            vm.recordLogs();
            h.verify(8, st, PROOF, vs[i]);
            (, bytes32[] memory writes) = vm.accesses(address(h));
            assertEq(writes.length, 0, "no write");
            assertEq(vm.getRecordedLogs().length, 0, "no log");
        }
        bytes memory other = bytes.concat(st, hex"00");
        for (uint256 i; i < 3; ++i) {
            vm.expectRevert(IPqzToken.ProofRejected.selector);
            h.verify(8, other, PROOF, vs[i]);
        }
    }

    // ---------------------------------------------------------------- OFFCHAIN (PQP-0060, PQP-0061)

    function _verdictOf(bytes memory s, bytes memory proof) internal view returns (IPqzToken.PqzVerdict memory) {
        return IPqzToken.PqzVerdict(
            address(h),
            block.chainid,
            PqzSet.PQZH_POOL_ID_MDS,
            keccak256(s),
            keccak256(proof),
            0,
            uint64(block.timestamp)
        );
    }

    function _signed(IPqzToken.PqzVerdict memory v) internal view returns (IPqzToken.PqzSignedVerdict memory sv) {
        bytes32 d = MessageHashUtils.toTypedDataHash(h.separator(), keccak256(abi.encode(PqzCore.VERDICT_TYPEHASH, v)));
        sv.pqzVerdict = v;
        sv.sig.signature = abi.encode(VERIFIER, UAKinds.PURPOSE_PQZ_VERDICT, d);
    }

    function _mismatch(uint8 f) internal pure returns (bytes memory) {
        return abi.encodeWithSelector(IPqzToken.PqzVerdictMismatch.selector, f);
    }

    function test_offchain_lands() public {
        h.setOffchain(VERIFIER, 0);
        vm.expectEmit(address(h));
        emit IPqzToken.PqzVerified(keccak256(st), keccak256(PROOF), VERIFIER, 0);
        h.verify(8, st, PROOF, _signed(_verdictOf(st, PROOF)));
    }

    function test_offchain_neverCallsPrecompile() public {
        h.setOffchain(VERIFIER, 0);
        pqz.accept(_input(8, st, PROOF)); // the precompile would accept: it is not asked
        vm.expectCall(PqzSafety.PQZ, bytes(""), 0);
        h.verify(8, st, PROOF, _signed(_verdictOf(st, PROOF)));
        IPqzToken.PqzSignedVerdict memory sv = _signed(_verdictOf(st, PROOF));
        sv.sig.signature = hex"00";
        vm.expectRevert(IPqzToken.PqzVerdictRejected.selector);
        h.verify(8, st, PROOF, sv);
    }

    /// Field 2 is `poolPsid` on a pool proof: the token's own (PQZL) id there is `PqzVerdictMismatch(2)`; the control lands.
    function test_offchain_verdictWithPqzlId_reverts() public {
        h.setOffchain(VERIFIER, 0);
        IPqzToken.PqzVerdict memory v = _verdictOf(st, PROOF);
        h.verify(8, st, PROOF, _signed(v));
        v.proofSystemId = PQZL_ID;
        IPqzToken.PqzSignedVerdict memory sv = _signed(v);
        vm.expectRevert(_mismatch(2));
        h.verify(8, st, PROOF, sv);
    }

    function test_offchain_statementHashBound() public {
        h.setOffchain(VERIFIER, 0);
        IPqzToken.PqzSignedVerdict memory sv = _signed(_verdictOf(st, PROOF));
        h.verify(8, st, PROOF, sv); // the control
        bytes memory other = bytes.concat(st, hex"00");
        vm.expectRevert(_mismatch(3));
        h.verify(8, other, PROOF, sv);
    }

    function test_offchain_proofHashBound() public {
        h.setOffchain(VERIFIER, 0);
        IPqzToken.PqzSignedVerdict memory sv = _signed(_verdictOf(st, PROOF));
        h.verify(8, st, PROOF, sv); // the control
        vm.expectRevert(_mismatch(4));
        h.verify(8, st, hex"c0fff0", sv);
    }
}

/// @notice The other direction of PQP-0061: op 1's verdict keeps the token's own id, so a verdict carrying the pool's id
///         is `PqzVerdictMismatch(2)` on a real `OFFCHAIN` token. UNAUDITED.
contract PqzPoolOp1VerdictTest is PqzOffchainBase {
    NormalPqzToken internal off;

    function setUp() public {
        if (!PqzSet.HAS_POOL) vm.skip(true);
        _offStack();
        off = _offToken("pqz-offchain", vA, false);
        _shieldOn(off, alice, 100);
    }

    function test_op1Verdict_withPoolId_reverts() public {
        (IPqzToken.PqzTransferArgs memory a, bytes memory st) = _op1Of(off, alice, bob, 5, true);
        IPqzToken.PqzVerdict memory v = _verdict(off, st, VPROOF);
        uint256 snap = vm.snapshotState();
        off.mtxConfidentialTransferSingle(a, VPROOF, _pqAuth(), "", _sign(off, VKEY, v)); // the control
        vm.revertToState(snap);
        v.proofSystemId = PqzSet.PQZH_POOL_ID_MDS;
        IPqzToken.PqzSignedVerdict memory sv = _sign(off, VKEY, v);
        vm.expectRevert(abi.encodeWithSelector(IPqzToken.PqzVerdictMismatch.selector, uint8(2)));
        off.mtxConfidentialTransferSingle(a, VPROOF, _pqAuth(), "", sv);
    }
}
