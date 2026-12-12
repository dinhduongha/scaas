// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {IZetherToken} from "../../../src/zether/IZetherToken.sol";
import {ZetherLib} from "../../../src/zether/ZetherLib.sol";
import {ZetherPoolLib} from "../../../src/zether/pool/ZetherPoolLib.sol";
import {ZetherPoolTypes} from "../../../src/zether/pool/ZetherPoolTypes.sol";

/// FORGE-ONLY: the typed-struct builders of `ZetherPoolLib` (internal) behind external calls, so the test hands them
/// calldata as the token's entries do.
contract TypedHarness {
    function depositHiddenStatement(
        ZetherPoolLib.Typed memory d,
        bytes32 depositor,
        IZetherToken.ZetherMulti calldata t,
        bytes32 leaf,
        bytes32 label,
        ZetherPoolTypes.ZetherPoolDelivery calldata delivery,
        uint64 validUntilBlock
    ) external pure returns (bytes32 structHash, bytes32 digest) {
        return ZetherPoolLib._depositHiddenStatement(d, depositor, t, leaf, label, delivery, validUntilBlock);
    }

    function depositHiddenSigned(
        bytes32 separator,
        bytes32 statementHash,
        bytes calldata transferProof,
        ZetherPoolTypes.ZetherPoolSigma calldata sigma,
        bytes calldata depositProof
    ) external pure returns (bytes32) {
        return ZetherPoolLib._depositHiddenSigned(separator, statementHash, transferProof, sigma, depositProof);
    }

    function depositPublic(
        ZetherPoolLib.Typed memory d,
        bytes32 depositor,
        uint64 denomination,
        bytes32 rightPair,
        bytes16 salt,
        uint64 nonce,
        ZetherPoolTypes.ZetherPoolDelivery calldata delivery,
        uint64 validUntilBlock
    ) external pure returns (bytes32) {
        return ZetherPoolLib._depositPublicDigest(
            d, depositor, denomination, rightPair, salt, nonce, delivery, validUntilBlock
        );
    }

    function withdrawCtx(
        bytes32 separator,
        ZetherPoolTypes.ZetherPoolWithdraw calldata w,
        ZetherPoolTypes.ZetherPoolDelivery calldata delivery,
        ZetherPoolTypes.ZetherPoolAuditorLink calldata link,
        bool linkOn
    ) external pure returns (bytes32) {
        return ZetherPoolLib._withdrawCtxDigest(separator, w, delivery, link, linkOn);
    }

    function withdrawHiddenCtx(
        bytes32 separator,
        ZetherPoolTypes.ZetherPoolWithdrawHidden calldata w,
        ZetherPoolTypes.ZetherPoolCredit calldata credit,
        ZetherPoolTypes.ZetherPoolDelivery calldata delivery,
        ZetherPoolTypes.ZetherPoolAuditorLink calldata link,
        bool linkOn
    ) external pure returns (bytes32) {
        return ZetherPoolLib._withdrawHiddenCtxDigest(separator, w, credit, delivery, link, linkOn);
    }

    function ragequitStatement(
        ZetherPoolLib.Typed memory d,
        bytes32 label,
        uint32 leafIndex,
        uint64 amount,
        bytes32 nullifier,
        uint64 validUntilBlock
    ) external pure returns (bytes32 structHash, bytes32 digest) {
        return ZetherPoolLib._ragequitStatement(d, label, leafIndex, amount, nullifier, validUntilBlock);
    }

    function ragequitSigned(bytes32 separator, bytes32 statementHash, bytes calldata proof)
        external
        pure
        returns (bytes32)
    {
        return ZetherPoolLib._ragequitSigned(separator, statementHash, proof);
    }

    function aspRoot(ZetherPoolLib.Typed memory d, bytes32 root, uint64 seq, uint64 validUntilBlock)
        external
        pure
        returns (bytes32)
    {
        return ZetherPoolLib._aspRootDigest(d, root, seq, validUntilBlock);
    }

    function auditorLinkHash(ZetherPoolTypes.ZetherPoolAuditorLink calldata link, bool on)
        external
        pure
        returns (bytes32)
    {
        return ZetherPoolLib._auditorLinkHash(link, on);
    }

    /// The transfer entries' own struct hash of `ZetherMulti` (`UAZetherTransfer`'s `args`).
    function transferHash(IZetherToken.ZetherMulti calldata t) external pure returns (bytes32) {
        return ZetherLib.hashMulti(t);
    }

    function ctx(bytes32 statementDigest) external pure returns (uint256) {
        return ZetherPoolLib._ctx(statementDigest);
    }
}

/// @notice zether-pool L2 Task 16 (anonymity contract spec §5, ZAP-0019, ZAP-0061, ZAP-0085): every pool typehash pinned to
///         its type string as the spec writes it; the statement and signed digests of every entry against
///         `smartcontracts/vectors/zether-pool/typed.json` (written by clientkeys; non-zero relayers and recipients, no
///         argument word equal to `chainUid`); the nested transfer hashed as the transfer entries hash it; the auditor
///         link hash zero when off; `ctx = digest mod r`; and every `bytes` or nested object hashed by the builders
///         themselves. UNAUDITED.
contract PoolTypedTest is Test {
    bytes32 constant DOMAIN_TYPEHASH =
        keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract,bytes32 salt)");
    string constant G1S = "G1(bytes32 x0,bytes32 x1,bytes32 y0,bytes32 y1)";
    string constant LEGS = "ZetherLeg(G1 yTo,G1 cOut,G1 cAud,G1 dAud)";
    string constant MULTIS =
        "ZetherMulti(uint64 accSeq,uint64 sendCounter,uint256 validUntilBlock,bytes16 salt,bytes32 beneficiaryUA,uint256 decoyFee,G1 yFrom,G1 dOut,G1 cDeb,ZetherLeg[] legs,bytes sealedMemo)";
    string constant DEP_STMT =
        "ZetherPoolDepositHiddenStatement(bytes32 chainUid,bytes32 depositor,ZetherMulti transfer,bytes32 leaf,bytes32 label,bytes32 deliveryHash,uint64 validUntilBlock)";
    string constant WITHDRAW =
        "ZetherPoolWithdraw(bytes32 chainUid,bytes32 root,bytes32 aspRoot,bytes32 nullifier,bytes32 changeLeaf,uint8 leg,bytes32 recipient,uint64 amount,bytes32 relayer,uint64 fee,uint64 validUntilBlock)";
    string constant WITHDRAW_HIDDEN =
        "ZetherPoolWithdrawHidden(bytes32 chainUid,bytes32 root,bytes32 aspRoot,bytes32 nullifier,bytes32 changeLeaf,bytes32 recipient,bytes32 wMemo,bytes32 relayer,uint64 fee,uint64 validUntilBlock)";
    string constant RQ_STMT =
        "ZetherPoolRagequitStatement(bytes32 chainUid,bytes32 label,uint32 leafIndex,uint64 amount,bytes32 nullifier,uint64 validUntilBlock)";

    TypedHarness h;
    string vec;
    ZetherPoolLib.Typed dom;

    function setUp() public {
        h = new TypedHarness();
        vec = vm.readFile(string.concat(vm.projectRoot(), "/../vectors/zether-pool/typed.json"));
        bytes32 chainUid = vm.parseJsonBytes32(vec, ".domain.salt");
        dom = ZetherPoolLib.Typed(
            keccak256(
                abi.encode(
                    DOMAIN_TYPEHASH,
                    keccak256(bytes(vm.parseJsonString(vec, ".domain.name"))),
                    keccak256(bytes(vm.parseJsonString(vec, ".domain.version"))),
                    vm.parseJsonUint(vec, ".domain.chainId"),
                    vm.parseJsonAddress(vec, ".domain.verifyingContract"),
                    chainUid
                )
            ),
            chainUid
        );
    }

    /// @notice The vector's domain is the one a Zether token signs under (CTR-MTX-0002, `ZetherLayer._domainName`;
    ///         `ZetherRevertPaths.t.sol` pins the token's side to the same literal). Every digest below is built from the
    ///         vector's domain, so without this check a wrong name in the vector passes them all (review D-11).
    function test_vectorDomain_isTheZetherTokenDomain() public view {
        assertEq(vm.parseJsonString(vec, ".domain.name"), "SCaaS ZetherToken");
        assertEq(vm.parseJsonString(vec, ".domain.version"), "1");
    }

    // ------------------------------------------------------------------ the pins (§5, ZAP-0085: referenced types sorted)

    function test_ZetherPoolDepositHiddenStatementTypehashIsPinned() public pure {
        assertEq(ZetherPoolLib.TH_DEPOSIT_HIDDEN_STATEMENT, keccak256(abi.encodePacked(DEP_STMT, G1S, LEGS, MULTIS)));
    }

    function test_ZetherPoolDepositHiddenTypehashIsPinned() public pure {
        assertEq(
            ZetherPoolLib.TH_DEPOSIT_HIDDEN,
            keccak256(
                abi.encodePacked(
                    "ZetherPoolDepositHidden(ZetherPoolDepositHiddenStatement statement,bytes32 transferProofHash,bytes32 sigmaHash,bytes32 depositProofHash)",
                    G1S,
                    LEGS,
                    MULTIS,
                    DEP_STMT
                )
            )
        );
    }

    function test_ZetherPoolDepositPublicTypehashIsPinned() public pure {
        assertEq(
            ZetherPoolLib.TH_DEPOSIT_PUBLIC,
            keccak256(
                "ZetherPoolDepositPublic(bytes32 chainUid,bytes32 depositor,uint64 denomination,bytes32 rightPair,bytes16 salt,uint64 nonce,bytes32 deliveryHash,uint64 validUntilBlock)"
            )
        );
    }

    function test_ZetherPoolWithdrawTypehashIsPinned() public pure {
        assertEq(ZetherPoolLib.TH_WITHDRAW, keccak256(bytes(WITHDRAW)));
    }

    function test_ZetherPoolWithdrawCtxTypehashIsPinned() public pure {
        assertEq(
            ZetherPoolLib.TH_WITHDRAW_CTX,
            keccak256(
                abi.encodePacked(
                    "ZetherPoolWithdrawCtx(ZetherPoolWithdraw w,bytes32 deliveryHash,bytes32 auditorLinkHash)", WITHDRAW
                )
            )
        );
    }

    function test_ZetherPoolWithdrawHiddenTypehashIsPinned() public pure {
        assertEq(ZetherPoolLib.TH_WITHDRAW_HIDDEN, keccak256(bytes(WITHDRAW_HIDDEN)));
    }

    function test_ZetherPoolWithdrawHiddenCtxTypehashIsPinned() public pure {
        assertEq(
            ZetherPoolLib.TH_WITHDRAW_HIDDEN_CTX,
            keccak256(
                abi.encodePacked(
                    "ZetherPoolWithdrawHiddenCtx(ZetherPoolWithdrawHidden w,bytes32 creditHash,bytes32 deliveryHash,bytes32 auditorLinkHash)",
                    WITHDRAW_HIDDEN
                )
            )
        );
    }

    function test_ZetherPoolRagequitStatementTypehashIsPinned() public pure {
        assertEq(ZetherPoolLib.TH_RAGEQUIT_STATEMENT, keccak256(bytes(RQ_STMT)));
    }

    function test_ZetherPoolRagequitTypehashIsPinned() public pure {
        assertEq(
            ZetherPoolLib.TH_RAGEQUIT,
            keccak256(
                abi.encodePacked("ZetherPoolRagequit(ZetherPoolRagequitStatement statement,bytes32 proofHash)", RQ_STMT)
            )
        );
    }

    function test_ZetherPoolAspRootTypehashIsPinned() public pure {
        assertEq(
            ZetherPoolLib.TH_ASP_ROOT,
            keccak256("ZetherPoolAspRoot(bytes32 chainUid,bytes32 root,uint64 seq,uint64 validUntilBlock)")
        );
    }

    /// The vector's typehashes are the contract's: clientkeys builds the same strings from its struct table.
    function test_typehashesEqualVector() public view {
        bytes32[10] memory th = [
            ZetherPoolLib.TH_DEPOSIT_HIDDEN_STATEMENT,
            ZetherPoolLib.TH_DEPOSIT_HIDDEN,
            ZetherPoolLib.TH_DEPOSIT_PUBLIC,
            ZetherPoolLib.TH_WITHDRAW,
            ZetherPoolLib.TH_WITHDRAW_CTX,
            ZetherPoolLib.TH_WITHDRAW_HIDDEN,
            ZetherPoolLib.TH_WITHDRAW_HIDDEN_CTX,
            ZetherPoolLib.TH_RAGEQUIT_STATEMENT,
            ZetherPoolLib.TH_RAGEQUIT,
            ZetherPoolLib.TH_ASP_ROOT
        ];
        for (uint256 i; i < th.length; ++i) {
            string memory p = string.concat(".structs[", vm.toString(i), "]");
            assertEq(
                th[i],
                vm.parseJsonBytes32(vec, string.concat(p, ".typehash")),
                vm.parseJsonString(vec, string.concat(p, ".name"))
            );
        }
        assertFalse(vm.keyExistsJson(vec, ".structs[10]"), "one pin per struct");
    }

    // ------------------------------------------------------------------ the digests

    function _n() internal view returns (uint256 n) {
        while (vm.keyExistsJson(vec, string.concat(".rows[", vm.toString(n), "]"))) ++n;
    }

    function _s(uint256 i, string memory key) internal view returns (string memory) {
        return vm.parseJsonString(vec, string.concat(".rows[", vm.toString(i), "].", key));
    }

    function _b32(uint256 i, string memory key) internal view returns (bytes32) {
        return vm.parseJsonBytes32(vec, string.concat(".rows[", vm.toString(i), "].", key));
    }

    function _bytes(uint256 i, string memory key) internal view returns (bytes memory) {
        return vm.parseJsonBytes(vec, string.concat(".rows[", vm.toString(i), "].", key));
    }

    function _is(uint256 i, string memory entry) internal view returns (bool) {
        return keccak256(bytes(_s(i, "entry"))) == keccak256(bytes(entry));
    }

    /// The row's statement digest (0 when the entry has none) and signed digest (0 when it is unsigned), as built.
    function _built(uint256 i) internal view returns (bytes32 stmt, bytes32 signed) {
        bytes memory a = _bytes(i, "stmtArgs");
        bytes memory b = _bytes(i, "signArgs");
        if (_is(i, "depositHidden")) return _depositHidden(a, b);
        if (_is(i, "depositPublic")) return (0, _depositPublic(a));
        if (_is(i, "withdraw")) return (_withdraw(a, _linkOn(i)), 0);
        if (_is(i, "withdrawHidden")) return (_withdrawHidden(a, _linkOn(i)), 0);
        if (_is(i, "ragequit")) return _ragequit(a, b);
        if (_is(i, "aspRoot")) {
            (bytes32 root, uint64 seq, uint64 vub) = abi.decode(a, (bytes32, uint64, uint64));
            return (0, h.aspRoot(dom, root, seq, vub));
        }
        revert("unknown entry");
    }

    function _linkOn(uint256 i) internal view returns (bool) {
        return vm.parseJsonBool(vec, string.concat(".rows[", vm.toString(i), "].linkOn"));
    }

    function _depositHidden(bytes memory a, bytes memory b) internal view returns (bytes32 stmt, bytes32 signed) {
        bytes32 sh;
        {
            (
                bytes32 depositor,
                IZetherToken.ZetherMulti memory t,
                bytes32 leaf,
                bytes32 label,
                ZetherPoolTypes.ZetherPoolDelivery memory d,
                uint64 vub
            ) = abi.decode(
                a, (bytes32, IZetherToken.ZetherMulti, bytes32, bytes32, ZetherPoolTypes.ZetherPoolDelivery, uint64)
            );
            (sh, stmt) = h.depositHiddenStatement(dom, depositor, t, leaf, label, d, vub);
        }
        (bytes memory tp, ZetherPoolTypes.ZetherPoolSigma memory sigma, bytes memory dp) =
            abi.decode(b, (bytes, ZetherPoolTypes.ZetherPoolSigma, bytes));
        signed = h.depositHiddenSigned(dom.separator, sh, tp, sigma, dp);
    }

    function _depositPublic(bytes memory a) internal view returns (bytes32) {
        (
            bytes32 depositor,
            uint64 denomination,
            bytes32 rightPair,
            bytes16 salt,
            uint64 nonce,
            ZetherPoolTypes.ZetherPoolDelivery memory d,
            uint64 vub
        ) = abi.decode(a, (bytes32, uint64, bytes32, bytes16, uint64, ZetherPoolTypes.ZetherPoolDelivery, uint64));
        return h.depositPublic(dom, depositor, denomination, rightPair, salt, nonce, d, vub);
    }

    function _withdraw(bytes memory a, bool on) internal view returns (bytes32) {
        (
            ZetherPoolTypes.ZetherPoolWithdraw memory w,
            ZetherPoolTypes.ZetherPoolDelivery memory d,
            ZetherPoolTypes.ZetherPoolAuditorLink memory l
        ) = abi.decode(
            a,
            (
                ZetherPoolTypes.ZetherPoolWithdraw,
                ZetherPoolTypes.ZetherPoolDelivery,
                ZetherPoolTypes.ZetherPoolAuditorLink
            )
        );
        return h.withdrawCtx(dom.separator, w, d, l, on);
    }

    function _withdrawHidden(bytes memory a, bool on) internal view returns (bytes32) {
        (
            ZetherPoolTypes.ZetherPoolWithdrawHidden memory w,
            ZetherPoolTypes.ZetherPoolCredit memory c,
            ZetherPoolTypes.ZetherPoolDelivery memory d,
            ZetherPoolTypes.ZetherPoolAuditorLink memory l
        ) = abi.decode(
            a,
            (
                ZetherPoolTypes.ZetherPoolWithdrawHidden,
                ZetherPoolTypes.ZetherPoolCredit,
                ZetherPoolTypes.ZetherPoolDelivery,
                ZetherPoolTypes.ZetherPoolAuditorLink
            )
        );
        return h.withdrawHiddenCtx(dom.separator, w, c, d, l, on);
    }

    function _ragequit(bytes memory a, bytes memory b) internal view returns (bytes32 stmt, bytes32 signed) {
        (bytes32 label, uint32 leafIndex, uint64 amount, bytes32 nullifier, uint64 vub) =
            abi.decode(a, (bytes32, uint32, uint64, bytes32, uint64));
        bytes32 sh;
        (sh, stmt) = h.ragequitStatement(dom, label, leafIndex, amount, nullifier, vub);
        signed = h.ragequitSigned(dom.separator, sh, abi.decode(b, (bytes)));
    }

    function _has(uint256 i, string memory key) internal view returns (bool) {
        return vm.keyExistsJson(vec, string.concat(".rows[", vm.toString(i), "].", key));
    }

    /// Both digests of every entry; each row's relayer and recipient non-zero, and no argument word equal to the
    /// domain's `chainUid` (a signed struct's `chainUid` is the token's own, never an argument's).
    function test_digestsEqualVector() public view {
        uint256 n = _n();
        assertEq(n, 9, "rows");
        for (uint256 i; i < n; ++i) {
            (bytes32 stmt, bytes32 signed) = _built(i);
            string memory name = _s(i, "name");
            assertEq(stmt, _has(i, "statementDigest") ? _b32(i, "statementDigest") : bytes32(0), name);
            assertEq(signed, _has(i, "signedDigest") ? _b32(i, "signedDigest") : bytes32(0), name);
            if (_has(i, "statementDigest")) assertNotEq(stmt, bytes32(0), name);
            if (_has(i, "signedDigest")) assertNotEq(signed, bytes32(0), name);
        }
    }

    /// The withdraws' relayer and recipient are non-zero in every row (a canonical zeroing would hide here).
    function test_vectorRelayerAndRecipientNonZero() public view {
        for (uint256 i; i < _n(); ++i) {
            bytes memory a = _bytes(i, "stmtArgs");
            if (_is(i, "withdraw")) {
                ZetherPoolTypes.ZetherPoolWithdraw memory w = _w(a);
                assertTrue(w.relayer != 0 && w.recipient != 0 && w.chainUid == dom.chainUid);
            } else if (_is(i, "withdrawHidden")) {
                ZetherPoolTypes.ZetherPoolWithdrawHidden memory w = _wh(a);
                assertTrue(w.relayer != 0 && w.recipient != 0 && w.chainUid == dom.chainUid);
            }
        }
    }

    function _w(bytes memory a) internal pure returns (ZetherPoolTypes.ZetherPoolWithdraw memory w) {
        (w,,) = abi.decode(
            a,
            (
                ZetherPoolTypes.ZetherPoolWithdraw,
                ZetherPoolTypes.ZetherPoolDelivery,
                ZetherPoolTypes.ZetherPoolAuditorLink
            )
        );
    }

    function _wh(bytes memory a) internal pure returns (ZetherPoolTypes.ZetherPoolWithdrawHidden memory w) {
        (w,,,) = abi.decode(
            a,
            (
                ZetherPoolTypes.ZetherPoolWithdrawHidden,
                ZetherPoolTypes.ZetherPoolCredit,
                ZetherPoolTypes.ZetherPoolDelivery,
                ZetherPoolTypes.ZetherPoolAuditorLink
            )
        );
    }

    /// §5.1: `transfer` is the struct hash the transfer entries sign (`ZetherLib.hashMulti`), equal to the vector's
    /// (clientkeys' `UAZetherTransfer` types), and the statement's string carries `ZetherMulti` as `UAZetherTransfer`'s.
    function test_nestedTransferIsUAZetherTransferHash() public view {
        for (uint256 i; i < _n(); ++i) {
            if (!_is(i, "depositHidden")) continue;
            (, IZetherToken.ZetherMulti memory t,,,,) = abi.decode(
                _bytes(i, "stmtArgs"),
                (bytes32, IZetherToken.ZetherMulti, bytes32, bytes32, ZetherPoolTypes.ZetherPoolDelivery, uint64)
            );
            assertEq(h.transferHash(t), _b32(i, "transferHash"));
            // the statement with the transfer word replaced by the entries' hash rebuilds the statement digest
            (bytes32 sh,) = h.depositHiddenStatement(dom, 0, t, 0, 0, _emptyDelivery(), 0);
            assertEq(
                sh,
                keccak256(
                    abi.encode(
                        ZetherPoolLib.TH_DEPOSIT_HIDDEN_STATEMENT,
                        dom.chainUid,
                        bytes32(0),
                        h.transferHash(t),
                        bytes32(0),
                        bytes32(0),
                        bytes32(0),
                        uint64(0)
                    )
                )
            );
        }
        // the UAZetherTransfer typehash ends with the same `G1`, `ZetherLeg`, `ZetherMulti` strings
        assertEq(
            keccak256(
                abi.encodePacked(
                    "UAZetherTransfer(bytes32 from,ZetherMulti args,bytes proof,uint256 batch,uint256 nonce,uint256 validUntil,uint32 mode,address relayer,uint256 fee,address feeRecipient)",
                    G1S,
                    LEGS,
                    MULTIS
                )
            ),
            keccak256(
                "UAZetherTransfer(bytes32 from,ZetherMulti args,bytes proof,uint256 batch,uint256 nonce,uint256 validUntil,uint32 mode,address relayer,uint256 fee,address feeRecipient)G1(bytes32 x0,bytes32 x1,bytes32 y0,bytes32 y1)ZetherLeg(G1 yTo,G1 cOut,G1 cAud,G1 dAud)ZetherMulti(uint64 accSeq,uint64 sendCounter,uint256 validUntilBlock,bytes16 salt,bytes32 beneficiaryUA,uint256 decoyFee,G1 yFrom,G1 dOut,G1 cDeb,ZetherLeg[] legs,bytes sealedMemo)"
            )
        );
    }

    function _emptyDelivery() internal pure returns (ZetherPoolTypes.ZetherPoolDelivery memory d) {}

    /// ZAP-0019: zero when the token's link is off, whatever the calldata holds; when on, the hash of `cA, dA, cCp` only.
    function test_auditorLinkHashZeroWhenOff() public view {
        ZetherPoolTypes.ZetherPoolAuditorLink memory l = _linkOf(3);
        assertEq(h.auditorLinkHash(l, false), bytes32(0));
        assertEq(h.auditorLinkHash(l, true), keccak256(abi.encode(l.cA, l.dA, l.cCp)));
        assertEq(h.auditorLinkHash(l, true), _b32(3, "auditorLinkHash"));
        assertEq(_b32(4, "auditorLinkHash"), bytes32(0));
        // responses and Σ commitments are outside it
        l.zL ^= 1;
        l.a1.x0 ^= bytes32(uint256(1));
        l.pok.zV ^= 1;
        assertEq(h.auditorLinkHash(l, true), _b32(3, "auditorLinkHash"));
    }

    function _linkOf(uint256 i) internal view returns (ZetherPoolTypes.ZetherPoolAuditorLink memory l) {
        assertTrue(_is(i, "withdraw") && _linkOn(i));
        (,, l) = abi.decode(
            _bytes(i, "stmtArgs"),
            (
                ZetherPoolTypes.ZetherPoolWithdraw,
                ZetherPoolTypes.ZetherPoolDelivery,
                ZetherPoolTypes.ZetherPoolAuditorLink
            )
        );
    }

    /// ZAP-0019, ZAP-0061: `ctx = uint256(statementDigest) mod r`, against the vector, rows with a digest above r included.
    function test_ctxIsDigestModR() public view {
        uint256 above;
        for (uint256 i; i < _n(); ++i) {
            if (!_has(i, "ctx")) continue;
            bytes32 d = _b32(i, "statementDigest");
            uint256 c = h.ctx(d);
            assertEq(c, vm.parseJsonUint(vec, string.concat(".rows[", vm.toString(i), "].ctx")), _s(i, "name"));
            assertEq(c, uint256(d) % ZetherPoolTypes.R);
            assertLt(c, ZetherPoolTypes.R);
            if (uint256(d) >= ZetherPoolTypes.R) ++above;
        }
        assertGt(above, 0, "a row whose digest is not below r");
        assertEq(h.ctx(bytes32(type(uint256).max)), type(uint256).max % ZetherPoolTypes.R);
    }

    /// §5: the builders take the bytes and nested objects and hash them themselves: one byte of any of them moves its
    /// digest (no caller-supplied hash is trusted).
    function test_noCallerSuppliedHash() public view {
        uint256 i = 0; // depositHidden/delivery
        assertTrue(_is(i, "depositHidden"));
        (bytes32 stmt0, bytes32 signed0) = _built(i);
        bytes memory a = _bytes(i, "stmtArgs");
        bytes memory b = _bytes(i, "signArgs");
        (bytes memory tp, ZetherPoolTypes.ZetherPoolSigma memory sigma, bytes memory dp) =
            abi.decode(b, (bytes, ZetherPoolTypes.ZetherPoolSigma, bytes));
        // the transfer proof, the Σ link (a response), the deposit proof: the signed digest moves, the statement does not
        tp[7] ^= 0x01;
        (bytes32 s1, bytes32 g1) = _depositHidden(a, abi.encode(tp, sigma, dp));
        assertEq(s1, stmt0);
        assertNotEq(g1, signed0);
        tp[7] ^= 0x01;
        sigma.zS ^= 1;
        (, g1) = _depositHidden(a, abi.encode(tp, sigma, dp));
        assertNotEq(g1, signed0);
        sigma.zS ^= 1;
        dp[100] ^= 0x01;
        (, g1) = _depositHidden(a, abi.encode(tp, sigma, dp));
        assertNotEq(g1, signed0);
        dp[100] ^= 0x01;
        _noCallerSuppliedHashTransfer(a, b, stmt0, signed0);
        _noCallerSuppliedHashWithdrawHidden();
        _noCallerSuppliedHashRagequit();
    }

    /// The transfer's memo and the delivery: both digests move.
    function _noCallerSuppliedHashTransfer(bytes memory a, bytes memory b, bytes32 stmt0, bytes32 signed0)
        internal
        view
    {
        bytes32 s1;
        bytes32 g1;
        (
            bytes32 depositor,
            IZetherToken.ZetherMulti memory t,
            bytes32 leaf,
            bytes32 label,
            ZetherPoolTypes.ZetherPoolDelivery memory d,
            uint64 vub
        ) = abi.decode(
            a, (bytes32, IZetherToken.ZetherMulti, bytes32, bytes32, ZetherPoolTypes.ZetherPoolDelivery, uint64)
        );
        t.sealedMemo[3] ^= 0x01;
        (s1, g1) = _depositHidden(abi.encode(depositor, t, leaf, label, d, vub), b);
        assertNotEq(s1, stmt0);
        assertNotEq(g1, signed0);
        t.sealedMemo[3] ^= 0x01;
        d.kemCt[1599] ^= 0x01;
        (s1, g1) = _depositHidden(abi.encode(depositor, t, leaf, label, d, vub), b);
        assertNotEq(s1, stmt0);
        assertNotEq(g1, signed0);
        d.kemCt[1599] ^= 0x01;
        (s1, g1) = _depositHidden(abi.encode(depositor, t, leaf, label, d, vub), b);
        assertEq(s1, stmt0, "restored");
        assertEq(g1, signed0, "restored");
    }

    function _noCallerSuppliedHashWithdrawHidden() internal view {
        uint256 i = 5; // withdrawHidden/link
        assertTrue(_is(i, "withdrawHidden"));
        bytes32 want = _b32(i, "statementDigest");
        (
            ZetherPoolTypes.ZetherPoolWithdrawHidden memory w,
            ZetherPoolTypes.ZetherPoolCredit memory c,
            ZetherPoolTypes.ZetherPoolDelivery memory d,
            ZetherPoolTypes.ZetherPoolAuditorLink memory l
        ) = abi.decode(
            _bytes(i, "stmtArgs"),
            (
                ZetherPoolTypes.ZetherPoolWithdrawHidden,
                ZetherPoolTypes.ZetherPoolCredit,
                ZetherPoolTypes.ZetherPoolDelivery,
                ZetherPoolTypes.ZetherPoolAuditorLink
            )
        );
        c.cWa.y1 ^= bytes32(uint256(1));
        assertNotEq(h.withdrawHiddenCtx(dom.separator, w, c, d, l, true), want);
        c.cWa.y1 ^= bytes32(uint256(1));
        d.sealedNote[0] ^= 0x01;
        assertNotEq(h.withdrawHiddenCtx(dom.separator, w, c, d, l, true), want);
        d.sealedNote[0] ^= 0x01;
        l.cCp.x1 ^= bytes32(uint256(1));
        assertNotEq(h.withdrawHiddenCtx(dom.separator, w, c, d, l, true), want);
        l.cCp.x1 ^= bytes32(uint256(1));
        assertEq(h.withdrawHiddenCtx(dom.separator, w, c, d, l, true), want);
    }

    function _noCallerSuppliedHashRagequit() internal view {
        uint256 i = 7;
        assertTrue(_is(i, "ragequit"));
        bytes memory a = _bytes(i, "stmtArgs");
        bytes memory proof = abi.decode(_bytes(i, "signArgs"), (bytes));
        proof[0] ^= 0x01;
        (, bytes32 signed) = _ragequit(a, abi.encode(proof));
        assertNotEq(signed, _b32(i, "signedDigest"));
    }
}
