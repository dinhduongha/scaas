// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {PqzSet} from "../../../src/pqz/PqzSet.sol";
import {IPqzPool} from "../../../src/pqz/pool/IPqzPool.sol";
import {IAdmin} from "../../../src/governance/IAdmin.sol";
import {PqzPoolLayerHarness} from "./PqzPoolLayerHarness.sol";
import {PqzPoolStore} from "../../../src/pqz/pool/PqzPoolStore.sol";
import {
    PqzPoolDigest,
    PqzPoolDelivery,
    PqzPoolPublicDeposit,
    PqzPoolRagequit,
    PqzPoolRagequitAuth,
    PqzPoolAspRoot,
    PqzPoolNoteIn,
    PqzPoolWithdraw,
    PqzPoolWithdrawHidden,
    PqzPoolWithdrawStepA,
    PqzPoolWithdrawStepB,
    PqzPoolLinkOpen,
    PqzPoolPayWithTax,
    PqzPoolTyped,
    PoolNotCanonical
} from "../../../src/pqz/pool/PqzPoolTypes.sol";
import {EnvKit} from "../../helpers/EnvKit.sol";

/// @dev The pool layer's typed parts behind a clone with a chain env (so `ChainEnvCode.chainUid()` is a real word).
contract PqzPoolTypedHarness is PqzPoolLayerHarness {
    function setOn(bool on) external {
        PqzPoolStore.layout().on = on;
    }

    /// the five common checks of §6 in order: the layer's four, then the digest
    function common(bytes32 chainUid, address token, uint64 validUntilBlock, PqzPoolDigest memory d) external view {
        _poolCommon(chainUid, token, validUntilBlock);
        PqzPoolTyped.canonical(d);
    }

    function publicDeposit(PqzPoolPublicDeposit memory s) external pure returns (bytes32) {
        return PqzPoolTyped.ctxOfPublicDeposit(s);
    }

    function ragequit(PqzPoolRagequit memory s) external pure returns (bytes32) {
        return PqzPoolTyped.ctxOfRagequit(s);
    }

    function ragequitAuth(PqzPoolRagequitAuth memory s) external pure returns (bytes32) {
        return PqzPoolTyped.ctxOfRagequitAuth(s);
    }

    function aspRoot(PqzPoolAspRoot memory s) external pure returns (bytes32) {
        return PqzPoolTyped.ctxOfAspRoot(s);
    }

    function noteIn(PqzPoolNoteIn memory s) external pure returns (bytes32) {
        return PqzPoolTyped.ctxOfNoteIn(s);
    }

    function withdraw(PqzPoolWithdraw memory s) external pure returns (bytes32) {
        return PqzPoolTyped.ctxOfWithdraw(s);
    }

    function withdrawHidden(PqzPoolWithdrawHidden memory s) external pure returns (bytes32) {
        return PqzPoolTyped.ctxOfWithdrawHidden(s);
    }

    function stepA(PqzPoolWithdrawStepA memory s) external pure returns (bytes32) {
        return PqzPoolTyped.ctxOfWithdrawStepA(s);
    }

    function stepB(PqzPoolWithdrawStepB memory s) external pure returns (bytes32) {
        return PqzPoolTyped.ctxOfWithdrawStepB(s);
    }

    function linkOpen(PqzPoolLinkOpen memory s) external pure returns (bytes32) {
        return PqzPoolTyped.ctxOfLinkOpen(s);
    }
}

/// @notice Task 8 (plan 2026-12-05-pqz-anonymity-l2): PQP-0109's structs, pinned typehashes, the context word `ctx` against
///         `typed.json` (the clientkeys generator's rows), every field bound, the common checks' order and the digests'
///         canonical form (PQP-0008). **UNAUDITED.**
contract PqzPoolTypedTest is Test {
    string internal constant G = "PqzPoolDigest(uint256 w0,uint256 w1)";
    string internal constant D = "PqzPoolDelivery(uint8 kemScheme,bytes kemCt,bytes sealedNote,bytes creatorMemo)";
    string internal constant R =
        "PqzPoolRagequit(bytes32 chainUid,address token,bytes32 depositor,uint64 depositNo,uint32 leafIndex,PqzPoolDigest nullifier,uint8 payout,uint64 amount,uint64 keyVersion,bytes16 salt,bytes32 openingsHash,uint64 validUntilBlock)";
    bytes32 internal constant UID = bytes32(uint256(0x7007));

    PqzPoolTypedHarness internal h;
    string internal json;

    function setUp() public {
        if (!PqzSet.HAS_POOL) vm.skip(true);
        json = vm.readFile(string.concat(vm.projectRoot(), "/../vectors/pqz-pool/", PqzSet.NAME, "/typed.json"));
        h = PqzPoolTypedHarness(
            EnvKit.clone(address(new PqzPoolTypedHarness()), EnvKit.env(UID, address(0), address(0), false))
        );
        h.setOn(true);
    }

    // ---------------------------------------------------------------- typehashes (PQP-0109), one pin each

    function _row(string memory name) internal view returns (bytes32) {
        for (uint256 i; i < 11; ++i) {
            string memory k = string.concat(".typehashes[", vm.toString(i), "]");
            if (keccak256(bytes(vm.parseJsonString(json, string.concat(k, ".name")))) == keccak256(bytes(name))) {
                return vm.parseJsonBytes32(json, string.concat(k, ".typehash"));
            }
        }
        revert("no typehash row");
    }

    function _pin(string memory name, bytes32 constant_, bytes32 literal) internal view {
        assertEq(constant_, literal, name);
        assertEq(_row(name), literal, string.concat(name, ": typed.json"));
    }

    function test_UAPqzPoolDepositHiddenTypehashIsPinned() public view {
        _pin(
            "UAPqzPoolDepositHidden",
            PqzPoolTyped.DEPOSIT_HIDDEN_TYPEHASH,
            0x57ea1d5a818bc5d707f705d2d54fa22289324a60d0a47277d5af967a2849742a
        );
    }

    function test_PqzPoolPublicDepositTypehashIsPinned() public view {
        _pin(
            "PqzPoolPublicDeposit",
            PqzPoolTyped.PUBLIC_DEPOSIT_TYPEHASH,
            0xb6e8c05b5b31bcfb4bcb4c8df762bb5a222e20760fcc7df88f1eac9fe65efbce
        );
    }

    function test_PqzPoolRagequitTypehashIsPinned() public view {
        _pin(
            "PqzPoolRagequit",
            PqzPoolTyped.RAGEQUIT_TYPEHASH,
            0x52b0f23e26234da689aad80d3e16d55623e53773cc1948712f2596efa198ab0c
        );
    }

    function test_PqzPoolRagequitAuthTypehashIsPinned() public view {
        _pin(
            "PqzPoolRagequitAuth",
            PqzPoolTyped.RAGEQUIT_AUTH_TYPEHASH,
            0x71f8ba33be9b869012851a40f192cea930709f4e50a4f4384f0921744395af49
        );
    }

    function test_PqzPoolAspRootTypehashIsPinned() public view {
        _pin(
            "PqzPoolAspRoot",
            PqzPoolTyped.ASP_ROOT_TYPEHASH,
            0x53f01176849b6b50b10c5e15b4c999e92d73946a42abc000197e4a0ea0eee0d3
        );
    }

    function test_PqzPoolNoteInTypehashIsPinned() public view {
        _pin(
            "PqzPoolNoteIn",
            PqzPoolTyped.NOTE_IN_TYPEHASH,
            0xc8a736b897c99607aa756c3650f20557c08ca4d59fb7feda3c1efdaf35c66c28
        );
    }

    function test_PqzPoolWithdrawTypehashIsPinned() public view {
        _pin(
            "PqzPoolWithdraw",
            PqzPoolTyped.WITHDRAW_TYPEHASH,
            0x26ad78890158fd19d4bba36c020f840bff5ed7a1fb75b75eeafecf6e18deb7cf
        );
    }

    function test_PqzPoolWithdrawHiddenTypehashIsPinned() public view {
        _pin(
            "PqzPoolWithdrawHidden",
            PqzPoolTyped.WITHDRAW_HIDDEN_TYPEHASH,
            0xa678fe3b8c774f91927caa96297314cd76454e08a0ae459dc1c664559c1e6de3
        );
    }

    function test_PqzPoolWithdrawStepATypehashIsPinned() public view {
        _pin(
            "PqzPoolWithdrawStepA",
            PqzPoolTyped.WITHDRAW_STEP_A_TYPEHASH,
            0xcbbba952c8c0145265972bd4af688eb0060e17efbe8469c11ae446aeb54539f9
        );
    }

    function test_PqzPoolWithdrawStepBTypehashIsPinned() public view {
        _pin(
            "PqzPoolWithdrawStepB",
            PqzPoolTyped.WITHDRAW_STEP_B_TYPEHASH,
            0x6302bf1da82b6c06a808f59a664db5ea50e4375cd49d85ac50956c1f79a619e6
        );
    }

    function test_PqzPoolLinkOpenTypehashIsPinned() public view {
        _pin(
            "PqzPoolLinkOpen",
            PqzPoolTyped.LINK_OPEN_TYPEHASH,
            0x11ad3fc1c61c5fe06e546de2f9f9ef908584a3af785f8867b1af02b9b52db0e6
        );
    }

    function test_purposeAndDigestTypehash() public pure {
        assertEq(PqzPoolTyped.PURPOSE_PQZ_POOL, keccak256("scaas.ua.purpose.pqz-pool.v1"));
        assertEq(PqzPoolTyped.DIGEST_TYPEHASH, keccak256(bytes(G)));
        assertEq(PqzPoolTyped.DELIVERY_TYPEHASH, keccak256(bytes(D)));
    }

    // ---------------------------------------------------------------- the fixture rows

    function _v(uint256 i, string memory typ) internal view returns (bytes memory) {
        return vm.parseJsonType(json, string.concat(".ctx[", vm.toString(i), "].value"), typ);
    }

    function _noteIn(uint256 i) internal view returns (PqzPoolNoteIn memory) {
        return abi.decode(
            _v(
                i,
                string.concat(
                    "PqzPoolNoteIn(bytes32 chainUid,address token,uint64 depositNo,PqzPoolDigest leaf,uint64 validUntilBlock)",
                    G
                )
            ),
            (PqzPoolNoteIn)
        );
    }

    function _withdraw(uint256 i) internal view returns (PqzPoolWithdraw memory) {
        return abi.decode(
            _v(
                i,
                string.concat(
                    "PqzPoolWithdraw(bytes32 chainUid,address token,PqzPoolDigest root,PqzPoolDigest aspRoot,PqzPoolDigest nullifier,PqzPoolDigest changeLeaf,PqzPoolDigest vMemo,bytes16 salt,bytes32 recipient,uint64 amount,address relayer,uint64 fee,bytes32 feeRecipient,PqzPoolDelivery delivery,PqzPoolDigest linkCommit,uint64 feeL,uint64 validUntilBlock)",
                    D,
                    G
                )
            ),
            (PqzPoolWithdraw)
        );
    }

    function _withdrawHidden(uint256 i) internal view returns (PqzPoolWithdrawHidden memory) {
        return abi.decode(
            _v(
                i,
                string.concat(
                    "PqzPoolWithdrawHidden(bytes32 chainUid,address token,PqzPoolDigest root,PqzPoolDigest nullifier,PqzPoolDigest changeLeaf,PqzPoolDigest vMemo,bytes16 salt,bytes32 recipient,uint64 recipientKeyVersion,address relayer,uint64 fee,bytes32 feeRecipient,bytes32 openingsHash,PqzPoolDelivery delivery,uint64 validUntilBlock)",
                    D,
                    G
                )
            ),
            (PqzPoolWithdrawHidden)
        );
    }

    function _stepA(uint256 i) internal view returns (PqzPoolWithdrawStepA memory) {
        return abi.decode(
            _v(
                i,
                string.concat(
                    "PqzPoolWithdrawStepA(bytes32 chainUid,address token,PqzPoolDigest root,PqzPoolDigest aspRoot,PqzPoolDigest nullifier,PqzPoolDigest changeLeaf,PqzPoolDigest vMemo,bytes16 salt,bytes32 recipient,PqzPoolDigest cw,bytes8 wMemo,address relayer,uint64 fee,bytes32 feeRecipient,uint64 feeB,PqzPoolDelivery delivery,PqzPoolDigest linkCommit,uint64 feeL,uint64 validUntilBlock)",
                    D,
                    G
                )
            ),
            (PqzPoolWithdrawStepA)
        );
    }

    function _stepB(uint256 i) internal view returns (PqzPoolWithdrawStepB memory) {
        return abi.decode(
            _v(
                i,
                string.concat(
                    "PqzPoolWithdrawStepB(bytes32 chainUid,address token,PqzPoolDigest nullifier,uint64 recipientKeyVersion,bytes32 openingsHash,address relayer,bytes32 feeRecipient,uint64 validUntilBlock)",
                    G
                )
            ),
            (PqzPoolWithdrawStepB)
        );
    }

    function _ragequit(uint256 i) internal view returns (PqzPoolRagequit memory) {
        return abi.decode(_v(i, string.concat(R, G)), (PqzPoolRagequit));
    }

    function _linkOpen(uint256 i) internal view returns (PqzPoolLinkOpen memory) {
        return abi.decode(
            _v(
                i,
                string.concat(
                    "PqzPoolLinkOpen(bytes32 chainUid,address token,PqzPoolDigest nullifier,bytes32 linkHash,address relayer,bytes32 feeRecipient,uint64 validUntilBlock)",
                    G
                )
            ),
            (PqzPoolLinkOpen)
        );
    }

    /// the three signed structs have no `ctx` row: one built from the fixture's words, its hash by EIP-712 written out
    function _publicDeposit() internal view returns (PqzPoolPublicDeposit memory s) {
        PqzPoolWithdraw memory w = _withdraw(_first("PqzPoolWithdraw"));
        (s.chainUid, s.token, s.depositor, s.denomination, s.passed) = (w.chainUid, w.token, w.recipient, 7, 1);
        (s.precommitment, s.salt, s.delivery, s.batch, s.nonce, s.validUntilBlock) =
        (w.changeLeaf, w.salt, w.delivery, 3, 9, w.validUntilBlock);
    }

    function _aspRoot() internal view returns (PqzPoolAspRoot memory s) {
        PqzPoolWithdraw memory w = _withdraw(_first("PqzPoolWithdraw"));
        (s.chainUid, s.token, s.root, s.batch, s.nonce, s.validUntilBlock) = (w.chainUid, w.token, w.root, 3, 9, 1000);
    }

    function _ragequitAuth() internal view returns (PqzPoolRagequitAuth memory s) {
        s.op = _ragequit(_first("PqzPoolRagequit"));
        s.proofHash = keccak256("proof");
    }

    function _n() internal view returns (uint256) {
        uint256 n;
        while (vm.keyExistsJson(json, string.concat(".ctx[", vm.toString(n), "]"))) {
            ++n;
        }
        return n;
    }

    function _struct(uint256 i) internal view returns (bytes32) {
        return keccak256(bytes(vm.parseJsonString(json, string.concat(".ctx[", vm.toString(i), "].struct"))));
    }

    function _first(string memory name) internal view returns (uint256) {
        uint256 n = _n();
        for (uint256 i; i < n; ++i) {
            if (_struct(i) == keccak256(bytes(name))) return i;
        }
        revert("no ctx row");
    }

    function _ctxOfRow(uint256 i) internal view returns (bytes32) {
        bytes32 s = _struct(i);
        if (s == keccak256("PqzPoolNoteIn")) return h.noteIn(_noteIn(i));
        if (s == keccak256("PqzPoolWithdraw")) {
            PqzPoolWithdraw memory w = _withdraw(i);
            // the unbound-looking fields are non-zero, so a client that zeroes them cannot match (AGENTS.md)
            assertTrue(w.relayer != address(0) && w.feeRecipient != 0 && w.recipient != 0 && w.salt != 0, "zero row");
            return h.withdraw(w);
        }
        if (s == keccak256("PqzPoolWithdrawHidden")) return h.withdrawHidden(_withdrawHidden(i));
        if (s == keccak256("PqzPoolWithdrawStepA")) return h.stepA(_stepA(i));
        if (s == keccak256("PqzPoolWithdrawStepB")) return h.stepB(_stepB(i));
        if (s == keccak256("PqzPoolRagequit")) return h.ragequit(_ragequit(i));
        if (s == keccak256("PqzPoolLinkOpen")) return h.linkOpen(_linkOpen(i));
        revert("unknown struct");
    }

    function test_ctxRows() public view {
        uint256 n = _n();
        assertGt(n, 62, "rows");
        for (uint256 i; i < 62; ++i) {
            bytes32 want = vm.parseJsonBytes32(json, string.concat(".ctx[", vm.toString(i), "].ctx"));
            assertEq(_ctxOfRow(i), want, string.concat("ctx row ", vm.toString(i)));
        }
    }

    /// the taxed step B's rows (spec 2026-12-22-pqz-pool-taxed-payment PPX-0041), after the 62: the type string and typehash,
    /// each `ctx` by EIP-712, and what is refused as one (the domain's digest, a rate declared `uint256`)
    function test_payWithTax_ctxRows() public view {
        string memory typ = string.concat(
            "PqzPoolPayWithTax(bytes32 chainUid,address token,PqzPoolDigest nullifier,bytes16 salt,bytes32 taxAccount,bytes32 feePayee,",
            "uint64 payeeKeyVersion,uint64 taxKeyVersion,uint64 feeKeyVersion,uint8 taxClass,uint32 taxRateLo,uint64 taxFloor,",
            "uint32 taxRateHi,uint64 taxCap,uint64 minAmt,uint32 feeRateLo,uint64 feeFloor,bytes32 payId,bytes32 openingsHash,",
            "address relayer,bytes32 feeRecipient,uint64 validUntilBlock)",
            G
        );
        assertEq(vm.parseJsonString(json, ".typehashes[11].name"), "PqzPoolPayWithTax");
        assertEq(vm.parseJsonString(json, ".typehashes[11].typeString"), typ);
        assertEq(vm.parseJsonBytes32(json, ".typehashes[11].typehash"), keccak256(bytes(typ)));
        uint256 n = _n();
        for (uint256 i = 62; i < n; ++i) {
            string memory k = vm.toString(i);
            assertEq(_struct(i), keccak256("PqzPoolPayWithTax"), k);
            bytes32 want = vm.parseJsonBytes32(json, string.concat(".ctx[", k, "].ctx"));
            assertEq(vm.eip712HashStruct(typ, _v(i, typ)), want, k);
            assertEq(PqzPoolTyped.ctxOfPayWithTax(abi.decode(_v(i, typ), (PqzPoolPayWithTax))), want, k);
            for (uint256 j; j < 2; ++j) {
                string memory r = string.concat(".refused[", vm.toString(2 * (i - 62) + j), "].refused");
                assertNotEq(vm.parseJsonBytes32(json, r), want, r);
            }
        }
    }

    /// the signed structs' `hashStruct`, each written out by EIP-712's encodeData
    function test_signedStructs_hashStruct() public view {
        PqzPoolPublicDeposit memory p = _publicDeposit();
        bytes32 dl = keccak256(
            abi.encode(
                keccak256(bytes(D)),
                p.delivery.kemScheme,
                keccak256(p.delivery.kemCt),
                keccak256(p.delivery.sealedNote),
                keccak256(p.delivery.creatorMemo)
            )
        );
        bytes32 pc = keccak256(abi.encode(keccak256(bytes(G)), p.precommitment.w0, p.precommitment.w1));
        bytes memory a = abi.encode(
            PqzPoolTyped.PUBLIC_DEPOSIT_TYPEHASH, p.chainUid, p.token, p.depositor, p.denomination, p.passed, pc
        );
        assertEq(
            h.publicDeposit(p), keccak256(bytes.concat(a, abi.encode(p.salt, dl, p.batch, p.nonce, p.validUntilBlock)))
        );

        PqzPoolAspRoot memory r = _aspRoot();
        bytes32 rt = keccak256(abi.encode(keccak256(bytes(G)), r.root.w0, r.root.w1));
        assertEq(
            h.aspRoot(r),
            keccak256(
                abi.encode(PqzPoolTyped.ASP_ROOT_TYPEHASH, r.chainUid, r.token, rt, r.batch, r.nonce, r.validUntilBlock)
            )
        );

        PqzPoolRagequitAuth memory q = _ragequitAuth();
        uint256 i = _first("PqzPoolRagequit");
        bytes32 inner = vm.parseJsonBytes32(json, string.concat(".ctx[", vm.toString(i), "].ctx"));
        assertEq(h.ragequitAuth(q), keccak256(abi.encode(PqzPoolTyped.RAGEQUIT_AUTH_TYPEHASH, inner, q.proofHash)));
    }

    // ---------------------------------------------------------------- every field bound

    function _flip(PqzPoolDigest memory d, bool hi) internal pure {
        // lane 3 of w0 or of w1 moved by one, kept canonical
        if (hi) d.w1 = uint64(d.w1) == 0 ? d.w1 + 1 : d.w1 - 1;
        else d.w0 = uint64(d.w0) == 0 ? d.w0 + 1 : d.w0 - 1;
    }

    function _flipD(PqzPoolDelivery memory d, uint256 k) internal pure {
        if (k == 0) d.kemScheme ^= 1;
        else if (k == 1) d.kemCt = bytes.concat(d.kemCt, hex"00");
        else if (k == 2) d.sealedNote = bytes.concat(d.sealedNote, hex"00");
        else d.creatorMemo = bytes.concat(d.creatorMemo, hex"00");
    }

    bytes32 internal constant B1 = bytes32(uint256(1));

    function test_ctx_bindsEveryField_noteIn() public view {
        uint256 r = _first("PqzPoolNoteIn");
        bytes32 c = h.noteIn(_noteIn(r));
        for (uint256 k; k < 6; ++k) {
            PqzPoolNoteIn memory s = _noteIn(r);
            if (k == 0) s.chainUid ^= B1;
            else if (k == 1) s.token = address(uint160(s.token) ^ 1);
            else if (k == 2) s.depositNo ^= 1;
            else if (k == 3) _flip(s.leaf, false);
            else if (k == 4) _flip(s.leaf, true);
            else s.validUntilBlock ^= 1;
            assertNotEq(h.noteIn(s), c, string.concat("noteIn field ", vm.toString(k)));
        }
    }

    function test_ctx_bindsEveryField_withdraw() public view {
        uint256 r = _first("PqzPoolWithdraw");
        bytes32 c = h.withdraw(_withdraw(r));
        for (uint256 k; k < 25; ++k) {
            PqzPoolWithdraw memory s = _withdraw(r);
            if (k == 0) s.chainUid ^= B1;
            else if (k == 1) s.token = address(uint160(s.token) ^ 1);
            else if (k < 4) _flip(s.root, k == 3);
            else if (k < 6) _flip(s.aspRoot, k == 5);
            else if (k < 8) _flip(s.nullifier, k == 7);
            else if (k < 10) _flip(s.changeLeaf, k == 9);
            else if (k < 12) _flip(s.vMemo, k == 11);
            else if (k == 12) s.salt ^= bytes16(B1 << 128);
            else if (k == 13) s.recipient ^= B1;
            else if (k == 14) s.amount ^= 1;
            else if (k == 15) s.relayer = address(uint160(s.relayer) ^ 1);
            else if (k == 16) s.fee ^= 1;
            else if (k == 17) s.feeRecipient ^= B1;
            else if (k < 22) _flipD(s.delivery, k - 18);
            else if (k == 22) _flip(s.linkCommit, false);
            else if (k == 23) s.feeL ^= 1;
            else s.validUntilBlock ^= 1;
            assertNotEq(h.withdraw(s), c, string.concat("withdraw field ", vm.toString(k)));
        }
        PqzPoolWithdraw memory t = _withdraw(r);
        _flip(t.linkCommit, true);
        assertNotEq(h.withdraw(t), c, "withdraw linkCommit.w1");
    }

    function test_ctx_bindsEveryField_withdrawHidden() public view {
        uint256 r = _first("PqzPoolWithdrawHidden");
        bytes32 c = h.withdrawHidden(_withdrawHidden(r));
        for (uint256 k; k < 20; ++k) {
            PqzPoolWithdrawHidden memory s = _withdrawHidden(r);
            if (k == 0) s.chainUid ^= B1;
            else if (k == 1) s.token = address(uint160(s.token) ^ 1);
            else if (k < 4) _flip(s.root, k == 3);
            else if (k < 6) _flip(s.nullifier, k == 5);
            else if (k < 8) _flip(s.changeLeaf, k == 7);
            else if (k < 10) _flip(s.vMemo, k == 9);
            else if (k == 10) s.salt ^= bytes16(B1 << 128);
            else if (k == 11) s.recipient ^= B1;
            else if (k == 12) s.recipientKeyVersion ^= 1;
            else if (k == 13) s.relayer = address(uint160(s.relayer) ^ 1);
            else if (k == 14) s.fee ^= 1;
            else if (k == 15) s.feeRecipient ^= B1;
            else if (k == 16) s.openingsHash ^= B1;
            else if (k == 17) _flipD(s.delivery, 2);
            else if (k == 18) _flipD(s.delivery, 0);
            else s.validUntilBlock ^= 1;
            assertNotEq(h.withdrawHidden(s), c, string.concat("withdrawHidden field ", vm.toString(k)));
        }
    }

    function test_ctx_bindsEveryField_stepA() public view {
        uint256 r = _first("PqzPoolWithdrawStepA");
        bytes32 c = h.stepA(_stepA(r));
        for (uint256 k; k < 26; ++k) {
            PqzPoolWithdrawStepA memory s = _stepA(r);
            if (k == 0) s.chainUid ^= B1;
            else if (k == 1) s.token = address(uint160(s.token) ^ 1);
            else if (k < 4) _flip(s.root, k == 3);
            else if (k < 6) _flip(s.aspRoot, k == 5);
            else if (k < 8) _flip(s.nullifier, k == 7);
            else if (k < 10) _flip(s.changeLeaf, k == 9);
            else if (k < 12) _flip(s.vMemo, k == 11);
            else if (k == 12) s.salt ^= bytes16(B1 << 128);
            else if (k == 13) s.recipient ^= B1;
            else if (k < 16) _flip(s.cw, k == 15);
            else if (k == 16) s.wMemo ^= bytes8(B1 << 192);
            else if (k == 17) s.relayer = address(uint160(s.relayer) ^ 1);
            else if (k == 18) s.fee ^= 1;
            else if (k == 19) s.feeRecipient ^= B1;
            else if (k == 20) s.feeB ^= 1;
            else if (k == 21) _flipD(s.delivery, 1);
            else if (k < 24) _flip(s.linkCommit, k == 23);
            else if (k == 24) s.feeL ^= 1;
            else s.validUntilBlock ^= 1;
            assertNotEq(h.stepA(s), c, string.concat("stepA field ", vm.toString(k)));
        }
    }

    function test_ctx_bindsEveryField_stepB() public view {
        uint256 r = _first("PqzPoolWithdrawStepB");
        bytes32 c = h.stepB(_stepB(r));
        for (uint256 k; k < 9; ++k) {
            PqzPoolWithdrawStepB memory s = _stepB(r);
            if (k == 0) s.chainUid ^= B1;
            else if (k == 1) s.token = address(uint160(s.token) ^ 1);
            else if (k < 4) _flip(s.nullifier, k == 3);
            else if (k == 4) s.recipientKeyVersion ^= 1;
            else if (k == 5) s.openingsHash ^= B1;
            else if (k == 6) s.relayer = address(uint160(s.relayer) ^ 1);
            else if (k == 7) s.feeRecipient ^= B1;
            else s.validUntilBlock ^= 1;
            assertNotEq(h.stepB(s), c, string.concat("stepB field ", vm.toString(k)));
        }
    }

    function test_ctx_bindsEveryField_ragequit() public view {
        uint256 r = _first("PqzPoolRagequit");
        bytes32 c = h.ragequit(_ragequit(r));
        for (uint256 k; k < 13; ++k) {
            PqzPoolRagequit memory s = _ragequit(r);
            if (k == 0) s.chainUid ^= B1;
            else if (k == 1) s.token = address(uint160(s.token) ^ 1);
            else if (k == 2) s.depositor ^= B1;
            else if (k == 3) s.depositNo ^= 1;
            else if (k == 4) s.leafIndex ^= 1;
            else if (k < 7) _flip(s.nullifier, k == 6);
            else if (k == 7) s.payout ^= 3;
            else if (k == 8) s.amount ^= 1;
            else if (k == 9) s.keyVersion ^= 1;
            else if (k == 10) s.salt ^= bytes16(B1 << 128);
            else if (k == 11) s.openingsHash ^= B1;
            else s.validUntilBlock ^= 1;
            assertNotEq(h.ragequit(s), c, string.concat("ragequit field ", vm.toString(k)));
        }
        PqzPoolRagequitAuth memory a = _ragequitAuth();
        bytes32 ca = h.ragequitAuth(a);
        a.proofHash ^= B1;
        assertNotEq(h.ragequitAuth(a), ca, "ragequitAuth proofHash");
        a = _ragequitAuth();
        a.op.amount ^= 1;
        assertNotEq(h.ragequitAuth(a), ca, "ragequitAuth op");
    }

    function test_ctx_bindsEveryField_linkOpen() public view {
        uint256 r = _first("PqzPoolLinkOpen");
        bytes32 c = h.linkOpen(_linkOpen(r));
        for (uint256 k; k < 8; ++k) {
            PqzPoolLinkOpen memory s = _linkOpen(r);
            if (k == 0) s.chainUid ^= B1;
            else if (k == 1) s.token = address(uint160(s.token) ^ 1);
            else if (k < 4) _flip(s.nullifier, k == 3);
            else if (k == 4) s.linkHash ^= B1;
            else if (k == 5) s.relayer = address(uint160(s.relayer) ^ 1);
            else if (k == 6) s.feeRecipient ^= B1;
            else s.validUntilBlock ^= 1;
            assertNotEq(h.linkOpen(s), c, string.concat("linkOpen field ", vm.toString(k)));
        }
    }

    function test_ctx_bindsEveryField_signed() public view {
        bytes32 c = h.publicDeposit(_publicDeposit());
        for (uint256 k; k < 15; ++k) {
            PqzPoolPublicDeposit memory s = _publicDeposit();
            if (k == 0) s.chainUid ^= B1;
            else if (k == 1) s.token = address(uint160(s.token) ^ 1);
            else if (k == 2) s.depositor ^= B1;
            else if (k == 3) s.denomination ^= 1;
            else if (k == 4) s.passed ^= 1;
            else if (k < 7) _flip(s.precommitment, k == 6);
            else if (k == 7) s.salt ^= bytes16(B1 << 128);
            else if (k < 12) _flipD(s.delivery, k - 8);
            else if (k == 12) s.batch ^= 1;
            else if (k == 13) s.nonce ^= 1;
            else s.validUntilBlock ^= 1;
            assertNotEq(h.publicDeposit(s), c, string.concat("publicDeposit field ", vm.toString(k)));
        }
        bytes32 ca = h.aspRoot(_aspRoot());
        for (uint256 k; k < 7; ++k) {
            PqzPoolAspRoot memory s = _aspRoot();
            if (k == 0) s.chainUid ^= B1;
            else if (k == 1) s.token = address(uint160(s.token) ^ 1);
            else if (k < 4) _flip(s.root, k == 3);
            else if (k == 4) s.batch ^= 1;
            else if (k == 5) s.nonce ^= 1;
            else s.validUntilBlock ^= 1;
            assertNotEq(h.aspRoot(s), ca, string.concat("aspRoot field ", vm.toString(k)));
        }
    }

    // ---------------------------------------------------------------- the common checks (§6), in order

    function _ok() internal view returns (bytes32 uid, address token, uint64 vub, PqzPoolDigest memory d) {
        (uid, token, vub) = (UID, address(h), uint64(block.number));
        d = _noteIn(_first("PqzPoolNoteIn")).leaf;
    }

    /// fault `f` (0 off, 1 token, 2 chain word, 3 expired, 4 digest) applied
    function _call(bool[5] memory f) internal returns (bytes memory err) {
        (bytes32 uid, address token, uint64 vub, PqzPoolDigest memory d) = _ok();
        h.setOn(!f[0]);
        if (f[1]) token = address(this);
        if (f[2]) uid = bytes32(uint256(0xbad));
        if (f[3]) vm.roll(uint256(vub) + 1);
        if (f[4]) d.w1 = d.w1 | uint256(type(uint64).max); // lane 3 of w1 at 2^64 - 1 >= q
        try h.common(uid, token, vub, d) {
            err = "";
        } catch (bytes memory e) {
            err = e;
        }
        vm.roll(vub);
        h.setOn(true);
    }

    function _errOf(uint256 f) internal pure returns (bytes memory) {
        if (f == 0) return abi.encodeWithSelector(IPqzPool.PoolDisabled.selector);
        if (f == 1) return abi.encodeWithSelector(IPqzPool.PoolTokenMismatch.selector);
        if (f == 2) return abi.encodeWithSelector(IAdmin.ChainUidMismatch.selector, UID, bytes32(uint256(0xbad)));
        if (f == 3) return abi.encodeWithSelector(IPqzPool.PoolExpired.selector);
        return abi.encodeWithSelector(PoolNotCanonical.selector);
    }

    function test_commonChecks_order() public {
        vm.roll(100);
        bool[5] memory none;
        assertEq(_call(none), "", "positive control");
        for (uint256 f; f < 5; ++f) {
            bool[5] memory one;
            one[f] = true;
            assertEq(_call(one), _errOf(f), string.concat("single fault ", vm.toString(f)));
        }
        for (uint256 f; f < 4; ++f) {
            bool[5] memory two;
            (two[f], two[f + 1]) = (true, true);
            assertEq(_call(two), _errOf(f), string.concat("pair ", vm.toString(f)));
        }
    }

    // ---------------------------------------------------------------- every digest field canonical (PQP-0008)

    /// lane 0 of w0 or lane 3 of w1 at q
    function _atQ(PqzPoolDigest memory d, bool hi) internal pure {
        if (hi) d.w1 = (d.w1 & ~uint256(type(uint64).max)) | PqzSet.Q;
        else d.w0 = (d.w0 & (type(uint256).max >> 64)) | (uint256(PqzSet.Q) << 192);
    }

    function _expectNc() internal {
        vm.expectRevert(PoolNotCanonical.selector);
    }

    function test_digestFields_canonical() public {
        for (uint256 side; side < 2; ++side) {
            bool hi = side == 1;
            {
                PqzPoolNoteIn memory s = _noteIn(_first("PqzPoolNoteIn"));
                _atQ(s.leaf, hi);
                _expectNc();
                h.noteIn(s);
            }
            for (uint256 k; k < 6; ++k) {
                PqzPoolWithdraw memory s = _withdraw(_first("PqzPoolWithdraw"));
                PqzPoolDigest[6] memory f;
                (f[0], f[1], f[2], f[3], f[4], f[5]) =
                (s.root, s.aspRoot, s.nullifier, s.changeLeaf, s.vMemo, s.linkCommit);
                _atQ(f[k], hi); // the members by reference: s changes
                _expectNc();
                h.withdraw(s);
            }
            for (uint256 k; k < 4; ++k) {
                PqzPoolWithdrawHidden memory s = _withdrawHidden(_first("PqzPoolWithdrawHidden"));
                PqzPoolDigest[4] memory f;
                (f[0], f[1], f[2], f[3]) = (s.root, s.nullifier, s.changeLeaf, s.vMemo);
                _atQ(f[k], hi);
                _expectNc();
                h.withdrawHidden(s);
            }
            for (uint256 k; k < 7; ++k) {
                PqzPoolWithdrawStepA memory s = _stepA(_first("PqzPoolWithdrawStepA"));
                PqzPoolDigest[7] memory f;
                (f[0], f[1], f[2], f[3], f[4], f[5], f[6]) =
                (s.root, s.aspRoot, s.nullifier, s.changeLeaf, s.vMemo, s.cw, s.linkCommit);
                _atQ(f[k], hi);
                _expectNc();
                h.stepA(s);
            }
            {
                PqzPoolWithdrawStepB memory s = _stepB(_first("PqzPoolWithdrawStepB"));
                _atQ(s.nullifier, hi);
                _expectNc();
                h.stepB(s);
            }
            {
                PqzPoolRagequit memory s = _ragequit(_first("PqzPoolRagequit"));
                _atQ(s.nullifier, hi);
                _expectNc();
                h.ragequit(s);
            }
            {
                PqzPoolRagequitAuth memory s = _ragequitAuth();
                _atQ(s.op.nullifier, hi);
                _expectNc();
                h.ragequitAuth(s);
            }
            {
                PqzPoolLinkOpen memory s = _linkOpen(_first("PqzPoolLinkOpen"));
                _atQ(s.nullifier, hi);
                _expectNc();
                h.linkOpen(s);
            }
            {
                PqzPoolPublicDeposit memory s = _publicDeposit();
                _atQ(s.precommitment, hi);
                _expectNc();
                h.publicDeposit(s);
            }
            {
                PqzPoolAspRoot memory s = _aspRoot();
                _atQ(s.root, hi);
                _expectNc();
                h.aspRoot(s);
            }
        }
        // the control: q - 1 in the same lanes is accepted
        PqzPoolNoteIn memory c = _noteIn(_first("PqzPoolNoteIn"));
        c.leaf.w1 = (c.leaf.w1 & ~uint256(type(uint64).max)) | (PqzSet.Q - 1);
        h.noteIn(c);
    }
}
