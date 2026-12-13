// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {IZetherToken} from "../../../src/zether/IZetherToken.sol";
import {IZetherPool} from "../../../src/zether/pool/IZetherPool.sol";
import {IZetherPoolVerifier} from "../../../src/zether/pool/IZetherPoolVerifier.sol";
import {PoolKeysHarness} from "./harness/PoolKeysHarness.sol";
import {PoolKeySetTwin} from "./harness/PoolVerifierTwin.sol";

/// @notice zether-pool L2 Task 9 (ZAP-0009): the verifier set's key views over L0's test-SRS keys, the `circuitId`
///         formula from the stored configuration and the token's own digest check (`sha256` of the served bytes
///         against the pinned digest, never the library's report). The release libraries are Step 7's. UNAUDITED.
contract PoolKeysTest is Test {
    PoolKeySetTwin set;
    PoolKeysHarness h;
    string keys;
    string proofs;

    function setUp() public {
        set = new PoolKeySetTwin();
        h = new PoolKeysHarness();
        string memory dir = string.concat(vm.projectRoot(), "/../vectors/zether-pool/");
        keys = vm.readFile(string.concat(dir, "keys.json"));
        proofs = vm.readFile(string.concat(dir, "proofs.json"));
    }

    function _k(uint8 c, string memory f) internal pure returns (string memory) {
        return string.concat(".rows[", vm.toString(c), "].", f);
    }

    function test_keyBytesEqualPreimageVector() public view {
        for (uint8 c; c < 19; ++c) {
            assertEq(vm.parseJsonUint(keys, _k(c, "circuitId")), c);
            assertEq(set.keyBytes(c), vm.parseJsonBytes(keys, _k(c, "preimage")), "the preimage");
        }
        vm.assertEq(keccak256(bytes(vm.parseJsonString(keys, ".rows[0].srs"))), keccak256("test-insecure"));
    }

    function test_digestEqualsSha256() public view {
        for (uint8 c; c < 19; ++c) {
            bytes32 d = vm.parseJsonBytes32(keys, _k(c, "digest"));
            assertEq(sha256(set.keyBytes(c)), d, "sha256 of the served bytes");
            assertEq(set.keyDigest(c), d, "the library's report");
            assertEq(set.POOL_KEY_DIGESTS(c), d, "the pinned digest");
        }
    }

    /// ZAP-0009: a withdraw `8 hidden + 4 ragequitMode + 2 association + auditorLink` (association: `CHAIN_DERIVED` or
    /// `NAMED_ASP`), a ragequit `16 + ragequitMode`, the deposit 18, on every configuration; the 16 withdraw ids all met.
    function test_circuitIdFormula() public {
        uint256 seen;
        for (uint8 rq; rq < 2; ++rq) {
            for (uint8 am; am < 3; ++am) {
                for (uint256 al; al < 2; ++al) {
                    h.setConfig(rq, al == 1, am);
                    uint256 base = 4 * rq + (am == 0 ? 0 : 2) + al;
                    assertEq(h.withdrawId(false), base, "public withdraw");
                    assertEq(h.withdrawId(true), 8 + base, "hidden withdraw");
                    assertEq(h.ragequitId(), 16 + rq, "ragequit");
                    assertEq(h.depositId(), 18, "deposit");
                    seen |= (1 << base) | (1 << (8 + base));
                }
            }
        }
        assertEq(seen, 0xffff, "all 16 withdraw ids");
    }

    function test_checkKeysHonestSet() public view {
        h.checkKeys(set, [uint8(0), 8, 16, 18]);
        h.checkKeys(set, [uint8(7), 15, 17, 18]);
    }

    /// A release digest set with one test library linked in: every key that library serves is refused.
    function test_oneTestLibraryInReleaseDigestSetRefused() public {
        for (uint8 c; c < 7; ++c) {
            set.pin(c, sha256(abi.encodePacked("release", c)));
        }
        vm.expectRevert(abi.encodeWithSelector(IZetherPool.PoolKeyDigest.selector, uint8(2)));
        h.checkKeys(set, [uint8(2), 10, 16, 18]);
        h.checkKeys(set, [uint8(7), 15, 17, 18]);
    }

    /// Codex B-18: a library whose `keyDigest` answers the pinned digest over another key's bytes.
    function test_libraryReportingReleaseDigestOverOtherBytes_refused() public {
        set.serve(2, set.keyBytes(0));
        set.report(2, set.POOL_KEY_DIGESTS(2));
        assertEq(set.keyDigest(2), set.POOL_KEY_DIGESTS(2), "the report agrees");
        vm.expectRevert(abi.encodeWithSelector(IZetherPool.PoolKeyDigest.selector, uint8(2)));
        h.checkKeys(set, [uint8(2), 10, 16, 18]);
    }

    /// Circuit 0's key served for circuit 2: the digest check refuses it, and so does the verifier (the key's own id).
    function test_keyOfAnotherVariantRefused() public {
        set.serve(2, set.keyBytes(0));
        vm.expectRevert(abi.encodeWithSelector(IZetherPool.PoolKeyDigest.selector, uint8(2)));
        h.checkKeys(set, [uint8(2), 10, 16, 18]);
        bytes32[] memory p = vm.parseJsonBytes32Array(proofs, ".rows[0].public");
        uint256[] memory pub = new uint256[](p.length);
        for (uint256 i; i < p.length; ++i) {
            pub[i] = uint256(p[i]);
        }
        bytes memory proof = vm.parseJsonBytes(proofs, ".rows[0].proof");
        IZetherToken.G1[] memory none;
        set.verify(0, pub, none, proof);
        vm.expectRevert(IZetherPoolVerifier.BadProof.selector);
        set.verify(2, pub, none, proof);
    }

    /// One row per position of the four keys (public withdraw, hidden withdraw, ragequit, deposit): each checked.
    function test_checkKeysEveryPosition() public {
        uint8[4] memory ids = [uint8(3), 11, 17, 18];
        for (uint256 at; at < 4; ++at) {
            PoolKeySetTwin s = new PoolKeySetTwin();
            s.pin(ids[at], bytes32(uint256(1)));
            vm.expectRevert(abi.encodeWithSelector(IZetherPool.PoolKeyDigest.selector, ids[at]));
            h.checkKeys(s, ids);
        }
    }
}
