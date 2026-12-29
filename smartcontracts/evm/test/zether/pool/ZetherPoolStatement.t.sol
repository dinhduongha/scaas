// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {IZetherToken} from "../../../src/zether/IZetherToken.sol";
import {IZetherVerifier, IZetherBurnVerifier} from "../../../src/zether/IZetherVerifier.sol";
import {ZetherTypes} from "../../../src/zether/ZetherTypes.sol";
import {ZetherStatements} from "../../../src/zether/ZetherStatements.sol";
import {ZetherVerifiers} from "../helpers/ZetherVerifiers.sol";

/// @notice The token views `ZetherStatements` reads, set from a vector row (etched at the row's token address).
contract PoolStmtMockToken {
    IZetherVerifier public verifier;
    address public registry;
    bytes32 public chainUid;
    uint256 public minDecoyFee;
    ZetherTypes.DisclosureMode public disclosureMode;
    bytes accC;
    bytes accD;
    uint64 accSeq;
    uint64 sendCounter;

    function set(IZetherVerifier v, address r, bytes32 c, ZetherTypes.DisclosureMode m) external {
        (verifier, registry, chainUid, disclosureMode) = (v, r, c, m);
    }

    function setAccount(bytes memory aC, bytes memory aD, uint64 seq, uint64 sc) external {
        (accC, accD, accSeq, sendCounter) = (aC, aD, seq, sc);
    }

    function setMinDecoyFee(uint256 f) external {
        minDecoyFee = f;
    }

    function confidentialFee() external pure returns (uint256) {
        return 0;
    }

    function maxDecryptableShielded() external pure returns (uint256) {
        return type(uint64).max;
    }

    function auditorKey() external pure returns (bytes memory) {
        return new bytes(128);
    }

    function auditorMode() external pure returns (ZetherTypes.AuditorMode) {
        return ZetherTypes.AuditorMode.NONE;
    }

    function accountState(ZetherTypes.UA) external view returns (IZetherToken.AccountState memory s) {
        s.accC = accC;
        s.accD = accD;
        s.accSeq = accSeq;
        s.sendCounter = sendCounter;
    }
}

/// @notice Every key is a registered Zether UA (the sink's too: the plain path's verify is what refuses it here).
contract PoolStmtAllRegistered {
    function kindOf(bytes32) external pure returns (uint16) {
        return ZetherTypes.KIND_ZETHER_BLS12381;
    }
}

/// @notice zether-pool L2 Task 2 (overview §2, ZAP-0015 (7), ZAP-0005): the multi-transfer statement under the pool `opTag`s,
///         against L0's `transfer_pool.json`. UNAUDITED.
contract ZetherPoolStatementTest is Test {
    uint256 constant HEADER = 512;
    uint256 constant P = 128;
    /// `proofSystemIdMulti` of today's transfer verifier: the pool tags move no proof system id (overview §2).
    bytes32 constant PSID_MULTI = 0x308445d65f3b833ee56c963286b2f2950c0dac8e629017a244ef2c60c40248a0;

    IZetherVerifier ver;
    ZetherStatements stm;
    address reg;
    string json;

    struct Row {
        bytes statement;
        bytes proof;
        bytes memo;
        bytes hPool;
        bytes32 digest;
        bool compact;
        address token;
        IZetherToken.ZetherMulti t;
    }

    function setUp() public {
        IZetherBurnVerifier b;
        (ver, b) = ZetherVerifiers.deploy();
        stm = new ZetherStatements();
        reg = address(new PoolStmtAllRegistered());
        json = vm.readFile(string.concat(vm.projectRoot(), "/../vectors/zether-pool/transfer_pool.json"));
    }

    function _word(bytes memory b, uint256 at) internal pure returns (bytes32 w) {
        assembly ("memory-safe") {
            w := mload(add(add(b, 32), at))
        }
    }

    function _slice(bytes memory b, uint256 at, uint256 n) internal pure returns (bytes memory o) {
        o = new bytes(n);
        for (uint256 i; i < n; ++i) {
            o[i] = b[at + i];
        }
    }

    function _pt(bytes memory b, uint256 at) internal pure returns (IZetherToken.G1 memory g) {
        g = IZetherToken.G1(_word(b, at), _word(b, at + 32), _word(b, at + 64), _word(b, at + 96));
    }

    /// Row `i`, its transfer rebuilt from its statement (zether.md §7 header, then `Y_f ‖ Y_a ‖ C_acc ‖ D_acc ‖ D_out ‖
    /// C_deb ‖ M ‖ legs`), and the mock token at the row's address in the row's account state.
    function _row(uint256 i) internal returns (Row memory r) {
        string memory k = string.concat(".transfers[", vm.toString(i), "]");
        r.statement = vm.parseJsonBytes(json, string.concat(k, ".statement"));
        r.proof = vm.parseJsonBytes(json, string.concat(k, ".proof"));
        r.memo = vm.parseJsonBytes(json, string.concat(k, ".memo"));
        r.hPool = vm.parseJsonBytes(json, string.concat(k, ".hPool"));
        r.digest = vm.parseJsonBytes32(json, string.concat(k, ".statementDigest"));
        r.compact = keccak256(bytes(vm.parseJsonString(json, string.concat(k, ".mode")))) == keccak256("compact");
        bytes memory s = r.statement;
        r.token = address(uint160(uint256(_word(s, 4 * 32))));
        uint256 m = uint256(_word(s, HEADER + 6 * P));
        assertEq(m, 1, "one leg");
        r.t.sendCounter = uint64(uint256(_word(s, 7 * 32)));
        r.t.accSeq = uint64(uint256(_word(s, 8 * 32)));
        r.t.beneficiaryUA = _word(s, 10 * 32);
        r.t.salt = bytes16(uint128(uint256(_word(s, 13 * 32))));
        r.t.validUntilBlock = uint256(_word(s, 15 * 32));
        r.t.yFrom = _pt(s, HEADER);
        r.t.dOut = _pt(s, HEADER + 4 * P);
        r.t.cDeb = _pt(s, HEADER + 5 * P);
        r.t.legs = new IZetherToken.ZetherLeg[](1);
        uint256 l = HEADER + 6 * P + 32;
        r.t.legs[0] = IZetherToken.ZetherLeg(_pt(s, l), _pt(s, l + P), _pt(s, l + 2 * P), _pt(s, l + 3 * P));
        r.t.sealedMemo = r.compact ? _slice(r.memo, 16, r.memo.length - 16) : bytes("");
        vm.etch(r.token, address(new PoolStmtMockToken()).code);
        PoolStmtMockToken(r.token)
            .set(
                ver,
                reg,
                _word(s, 3 * 32),
                r.compact ? ZetherTypes.DisclosureMode.COMPACT : ZetherTypes.DisclosureMode.BUNDLE
            );
        PoolStmtMockToken(r.token)
            .setAccount(_slice(s, HEADER + 2 * P, P), _slice(s, HEADER + 3 * P, P), r.t.accSeq, r.t.sendCounter);
    }

    function _plainMode(Row memory r) internal pure returns (ZetherTypes.TransferMode) {
        return r.compact ? ZetherTypes.TransferMode.HASH : ZetherTypes.TransferMode.BUNDLE;
    }

    function test_poolStatementEqualsVector() public {
        for (uint256 i; i < 2; ++i) {
            Row memory r = _row(i);
            bytes memory got = stm.poolDepositStatement(r.token, r.t, r.hPool, r.digest);
            assertEq(got, r.statement, "the pool statement equals the L0 row");
            assertEq(
                _word(got, 0),
                r.compact ? ZetherTypes.OP_POOL_DEPOSIT_HASH : ZetherTypes.OP_POOL_DEPOSIT_BUNDLE,
                "the pool opTag of the token's mode"
            );
        }
        assertEq(ZetherTypes.OP_POOL_DEPOSIT_HASH, keccak256("SCAAS-ZETHER-OP-POOL-DEPOSIT-V1/HASH"));
        assertEq(ZetherTypes.OP_POOL_DEPOSIT_BUNDLE, keccak256("SCAAS-ZETHER-OP-POOL-DEPOSIT-V1/BUNDLE"));
    }

    function test_verifierAcceptsPoolTags() public {
        for (uint256 i; i < 2; ++i) {
            Row memory r = _row(i);
            assertTrue(ver.verifyTransferMulti(r.statement, r.proof), "the row's proof verifies under the pool tag");
            bytes memory other = r.statement;
            assembly ("memory-safe") {
                mstore(add(other, 32), keccak256(0, 0))
            }
            assertFalse(ver.verifyTransferMulti(other, r.proof), "another opTag word: refused");
        }
    }

    function test_proofSystemIdMultiUnchanged() public view {
        assertEq(ver.proofSystemIdMulti(), PSID_MULTI);
    }

    /// ZAP-0005's negative vector, first half: the row's `(t, proof)` through each plain entry's statement (HASH:
    /// `mtxConfidentialTransferCompact`, and `mtxConfidentialTransfer` on a `COMPACT` token; BUNDLE:
    /// `mtxConfidentialTransfer` on a `BUNDLE` token) does not verify, with the sink taken as registered.
    function test_plainEntriesRefusePoolStatement() public {
        for (uint256 i; i < 2; ++i) {
            Row memory r = _row(i);
            bytes memory plain = stm.transferStatement(r.token, r.t, _plainMode(r), 0, 0, bytes32(0));
            assertTrue(
                _word(plain, 0) != ZetherTypes.OP_POOL_DEPOSIT_HASH
                    && _word(plain, 0) != ZetherTypes.OP_POOL_DEPOSIT_BUNDLE,
                "a plain entry's statement never carries a pool opTag"
            );
            assertFalse(ver.verifyTransferMulti(plain, r.proof), "a plain statement refuses the pool proof");
            plain = stm.transferStatement(r.token, r.t, _plainMode(r), 0, 0, r.digest);
            assertFalse(ver.verifyTransferMulti(plain, r.proof), "relayed with the digest as binding: refused too");
        }
    }

    /// A plain transfer whose leg key is `H_pool`: the sink is no registered UA (ZAP-0005).
    function test_transferToSinkKeyRefused() public {
        Row memory r = _row(1);
        vm.etch(reg, address(new PoolStmtOnlyKey(ZetherTypes.toUA(abi.encode(r.t.yFrom)))).code);
        vm.expectRevert(abi.encodeWithSelector(IZetherToken.AccountNotRegistered.selector, ZetherTypes.toUA(r.hPool)));
        stm.transferStatement(r.token, r.t, _plainMode(r), 0, 0, bytes32(0));
    }

    /// The floor still binds a plain transfer; the pool leg (decoy 0) is exempt by the library's parameter.
    function test_decoyFloorStillAppliesToTransfers() public {
        for (uint256 i; i < 2; ++i) {
            Row memory r = _row(i);
            PoolStmtMockToken(r.token).setMinDecoyFee(1);
            vm.expectRevert(abi.encodeWithSelector(IZetherToken.DecoyFeeOutOfRange.selector, 0, 1));
            stm.transferStatement(r.token, r.t, _plainMode(r), 0, 0, bytes32(0));
            assertEq(stm.poolDepositStatement(r.token, r.t, r.hPool, r.digest), r.statement, "the pool leg is exempt");
        }
    }

    /// The plain builder is unchanged: on the row's transfer it gives the row's bytes but for word 0 (the plain
    /// `opTag`) and word 6 (binding 0 on a direct call); the tag word stays `ZTX_V1_DIRECT`.
    function test_existingTransferPinsUnchanged() public {
        for (uint256 i; i < 2; ++i) {
            Row memory r = _row(i);
            bytes memory plain = stm.transferStatement(r.token, r.t, _plainMode(r), 0, 0, bytes32(0));
            assertEq(plain.length, r.statement.length);
            assertEq(
                _word(plain, 0),
                r.compact
                    ? keccak256("SCAAS-ZETHER-OP-TRANSFER-MULTI-V1/HASH")
                    : keccak256("SCAAS-ZETHER-OP-TRANSFER-MULTI-V1/BUNDLE")
            );
            assertEq(_word(plain, 6 * 32), bytes32(0));
            assertEq(_word(plain, 5 * 32), keccak256("ZTX_V1_DIRECT"));
            assertEq(_word(r.statement, 5 * 32), keccak256("ZTX_V1_DIRECT"), "the pool header's bindingTag");
            for (uint256 w = 32; w < plain.length; w += 32) {
                if (w == 6 * 32) continue;
                assertEq(_word(plain, w), _word(r.statement, w), "every other word equal");
            }
        }
    }

    /// The pool leg's own checks: one leg, its key the sink (ZAP-0015 (2)'s guard repeated in the library).
    function test_poolLegRefusesOtherKey() public {
        Row memory r = _row(1);
        bytes memory other = abi.encode(r.t.yFrom);
        vm.expectRevert(IZetherToken.PoolSinkKey.selector);
        stm.poolDepositStatement(r.token, r.t, other, r.digest);
        IZetherToken.ZetherLeg[] memory two = new IZetherToken.ZetherLeg[](2);
        (two[0], two[1]) = (r.t.legs[0], r.t.legs[0]);
        r.t.legs = two;
        vm.expectRevert(IZetherToken.PoolDepositLegs.selector);
        stm.poolDepositStatement(r.token, r.t, r.hPool, r.digest);
    }
}

/// @notice One registered key: the sender's.
contract PoolStmtOnlyKey {
    ZetherTypes.UA immutable ua;

    constructor(ZetherTypes.UA u) {
        ua = u;
    }

    function kindOf(bytes32 x) external view returns (uint16) {
        return x == ZetherTypes.UA.unwrap(ua) ? ZetherTypes.KIND_ZETHER_BLS12381 : 0;
    }
}
