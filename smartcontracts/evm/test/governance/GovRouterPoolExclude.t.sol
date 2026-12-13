// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {MessageHashUtils} from "@openzeppelin/contracts/utils/cryptography/MessageHashUtils.sol";
import {GovernanceRouter} from "../../src/governance/GovernanceRouter.sol";
import {GovernanceRouterTypes as T} from "../../src/governance/GovernanceRouterBase.sol";
import {IMetaTx} from "../../src/metatx/IMetaTx.sol";
import {MetaTxLib} from "../../src/common/MetaTxLib.sol";
import {IUARegistry} from "../../src/ua/IUARegistry.sol";
import {PqzPoolDigest} from "../../src/pqz/pool/PqzPoolTypes.sol";
import {UALedgerBase} from "../ua/UALedgerBase.sol";
import {TYPED_OPS, msgField, domainField, checkRow, rowKey} from "../metatx/NamedEntry.t.sol";
import {PoolExcludeStub} from "./PoolExcludeStub.sol";

/// CTR-GOV-0034 on the router (PQP-0110's router half; ZAP-0025's): `mtxPqzPoolExclude` and `mtxZetherPoolExclude` run the rows of
/// `typed_ops.json` (clientkeys' own EIP-712 encoder) verbatim on a real router at the row's `verifyingContract`, against
/// the stub at the row's `target`: the row's native signature is accepted only where the router hashes what clientkeys
/// hashed, and the stub sees every named argument. Fee mode `NONE`, relayable at fee 0. **UNAUDITED.**
contract GovRouterPoolExcludeTest is UALedgerBase {
    string internal constant K = "gov_router";
    string internal constant PQZ = "UAPqzPoolExclude";
    string internal constant ZETHER = "UAZetherPoolExclude";
    /// the calldata word of the envelope's `relayer` and `feeRecipient`, after the selector (the envelope is static, first)
    uint256 internal constant W_RELAYER = 5;
    uint256 internal constant W_FEE_RECIPIENT = 7;
    /// the calldata word of `chainUid`: after the envelope (8), `target` and the op's own words
    uint256 internal constant W_CHAIN_PQZ = 8 + 4; // target, depositNo, ref, the offset of `path`
    uint256 internal constant W_CHAIN_ZETHER = 8 + 3 + 32; // target, label, ref, the 32 siblings in place
    address internal constant STRANGER = address(0xBEEF);

    string internal j;
    address internal router;
    bytes32 internal me;

    function setUp() public override {
        super.setUp();
        j = vm.readFile(TYPED_OPS);
        router = vm.parseJsonAddress(j, domainField(PQZ, K, "domain.verifyingContract"));
        deployCodeTo(
            "GovernanceRouter.sol:GovernanceRouter", abi.encode(chainUidA, REG_L, address(0), false, address(0)), router
        );
        me = vm.parseJsonBytes32(j, ".key.ua");
        _stubAt(PQZ);
        _stubAt(ZETHER);
    }

    function _stubAt(string memory op) internal {
        vm.etch(vm.parseJsonAddress(j, msgField(op, "target")), address(new PoolExcludeStub()).code);
    }

    function _stub(string memory op) internal view returns (PoolExcludeStub) {
        return PoolExcludeStub(vm.parseJsonAddress(j, msgField(op, "target")));
    }

    function _cd(string memory op) internal view returns (bytes memory) {
        return vm.parseJsonBytes(j, domainField(op, K, "calldata"));
    }

    function _send(bytes memory cd) internal returns (bool ok, bytes memory ret) {
        vm.prank(STRANGER);
        (ok, ret) = router.call(cd);
    }

    function _run(bytes memory cd) internal {
        (bool ok, bytes memory ret) = _send(cd);
        if (!ok) {
            assembly ("memory-safe") { revert(add(ret, 32), mload(ret)) }
        }
    }

    /// `cd` with calldata word `w` (after the selector) set to `v`.
    function _word(bytes memory cd, uint256 w, bytes32 v) internal pure returns (bytes memory out) {
        out = bytes.concat(cd);
        uint256 at = 4 + 32 * w;
        assembly ("memory-safe") { mstore(add(add(out, 32), at), v) }
    }

    function _lane(string memory op) internal view returns (uint256) {
        return vm.parseJsonUint(j, msgField(op, "batch"));
    }

    // ------------------------------------------------------------------ the pins

    function test_forwardedSelectorConstants() public pure {
        assertEq(
            T.POOL_EXCLUDE_PQZ_SELECTOR, bytes4(keccak256("poolExclude(uint64,bytes32,(uint256,uint256)[],bytes32)"))
        );
        assertEq(T.POOL_EXCLUDE_ZETHER_SELECTOR, bytes4(keccak256("poolExclude(bytes32,bytes32,bytes32[32],bytes32)")));
        assertEq(T.POOL_EXCLUDE_PQZ_SELECTOR, bytes4(0x034cfbb0));
        assertEq(T.POOL_EXCLUDE_ZETHER_SELECTOR, bytes4(0x7f687dd7));
    }

    // ------------------------------------------------------------------ the rows, run verbatim

    function test_pqzExclude_forwardsNamedArgs() public {
        checkRow(j, PQZ, K);
        _run(_cd(PQZ));
        PoolExcludeStub s = _stub(PQZ);
        assertEq(s.calls(), 1);
        assertEq(s.sender(), router);
        assertEq(s.depositNo(), vm.parseJsonUint(j, msgField(PQZ, "depositNo")));
        assertEq(s.ref(), vm.parseJsonBytes32(j, msgField(PQZ, "ref")));
        assertEq(s.chainUid(), vm.parseJsonBytes32(j, msgField(PQZ, "chainUid")));
        PqzPoolDigest[] memory p = s.path();
        assertEq(p.length, 32, "the row's path: 32 digests");
        for (uint256 i; i < 32; ++i) {
            string memory at = string.concat(msgField(PQZ, "path"), "[", vm.toString(i), "]");
            assertEq(p[i].w0, vm.parseJsonUint(j, string.concat(at, ".w0")));
            assertEq(p[i].w1, vm.parseJsonUint(j, string.concat(at, ".w1")));
            for (uint256 k; k < i; ++k) {
                assertTrue(p[k].w0 != p[i].w0 && p[k].w1 != p[i].w1, "distinct members");
            }
        }
        assertEq(GovernanceRouter(router).mtxNonce(me, _lane(PQZ)), 1);
    }

    function test_zetherExclude_forwardsNamedArgs() public {
        checkRow(j, ZETHER, K);
        _run(_cd(ZETHER));
        PoolExcludeStub s = _stub(ZETHER);
        assertEq(s.calls(), 1);
        assertEq(s.sender(), router);
        assertEq(s.label(), vm.parseJsonBytes32(j, msgField(ZETHER, "label")));
        assertEq(s.ref(), vm.parseJsonBytes32(j, msgField(ZETHER, "ref")));
        assertEq(s.chainUid(), vm.parseJsonBytes32(j, msgField(ZETHER, "chainUid")));
        bytes32[] memory want = vm.parseJsonBytes32Array(j, msgField(ZETHER, "siblings"));
        bytes32[32] memory got = s.siblings();
        assertEq(want.length, 32, "the row's siblings: 32 words");
        for (uint256 i; i < 32; ++i) {
            assertEq(got[i], want[i]);
            for (uint256 k; k < i; ++k) {
                assertTrue(got[k] != got[i], "distinct siblings");
            }
        }
        assertEq(GovernanceRouter(router).mtxNonce(me, _lane(ZETHER)), 1);
    }

    /// The empty `path` (`poolAssocStep() = 2`): signed as `keccak256("")`, forwarded as an empty array. The test's own
    /// EIP-712 encoding (the row's domain separator, `T`'s typehash), signed by the row's key.
    function test_pqzExclude_emptyPath() public {
        PoolExcludeStub s = _stub(PQZ);
        address target = address(s);
        MetaTxLib.UAEnvelope memory e =
            MetaTxLib.UAEnvelope(me, 7, 0, block.timestamp + 1 hours, 0, address(0), 0, address(0));
        (uint64 dn, bytes32 ref, bytes32 cu) = (9, keccak256("ref"), vm.parseJsonBytes32(j, msgField(PQZ, "chainUid")));
        bytes32 sh = keccak256(
            bytes.concat(
                abi.encode(T.UA_PQZ_POOL_EXCLUDE, e.from, target, dn, ref, keccak256(""), cu),
                abi.encode(e.batch, e.nonce, e.validUntil, e.mode, address(0), e.fee, address(0))
            )
        );
        bytes32 d = MessageHashUtils.toTypedDataHash(vm.parseJsonBytes32(j, domainField(PQZ, K, "domainSeparator")), sh);
        (uint8 v, bytes32 r, bytes32 ss) = vm.sign(rowKey(j), d);
        IUARegistry.UASig memory a;
        a.signature = abi.encodePacked(r, ss, v);
        _run(abi.encodeCall(GovernanceRouter.mtxPqzPoolExclude, (e, target, dn, ref, new PqzPoolDigest[](0), cu, a)));
        assertEq(s.calls(), 1);
        assertEq(s.path().length, 0);
        assertEq(s.depositNo(), dn);
        assertEq(s.ref(), ref);
    }

    /// Fee mode `NONE` leaves `relayer` and `feeRecipient` unbound: the row signed with both 0 lands with both non-zero in
    /// the envelope (`MetaTxLib.canon`), per op.
    function test_relayedDigest_nonZeroRelayerAndFeeRecipient_equalsZeroedForm() public {
        string[2] memory ops = [PQZ, ZETHER];
        for (uint256 i; i < 2; ++i) {
            uint256 snap = vm.snapshotState(); // both rows sign nonce 0 of one lane
            assertEq(vm.parseJsonUint(j, msgField(ops[i], "mode")), 0, "the row leaves both unbound");
            bytes memory cd = _word(_cd(ops[i]), W_RELAYER, bytes32(uint256(uint160(address(0xBA)))));
            cd = _word(cd, W_FEE_RECIPIENT, bytes32(uint256(uint160(address(0xBB)))));
            _run(cd);
            assertEq(_stub(ops[i]).calls(), 1, ops[i]);
            vm.revertToState(snap);
        }
    }

    /// Relayable at fee 0, by any relayer.
    function test_exclude_feeZeroRelays() public {
        string[2] memory ops = [PQZ, ZETHER];
        for (uint256 i; i < 2; ++i) {
            uint256 snap = vm.snapshotState(); // both rows sign nonce 0 of one lane
            assertEq(vm.parseJsonUint(j, msgField(ops[i], "fee")), 0, ops[i]);
            _run(_cd(ops[i]));
            assertEq(_stub(ops[i]).calls(), 1, ops[i]);
            assertEq(GovernanceRouter(router).mtxNonce(me, _lane(ops[i])), 1, ops[i]);
            vm.revertToState(snap);
        }
    }

    /// The chain word is signed: the row's calldata with a sibling chain's word is refused by the signature (`MetaTxBadSignature`), nothing
    /// forwarded and no nonce spent; the untouched row lands (the control).
    function test_exclude_siblingChainWord_refused() public {
        string[2] memory ops = [PQZ, ZETHER];
        uint256[2] memory w = [W_CHAIN_PQZ, W_CHAIN_ZETHER];
        bytes32 sibling = keccak256("a sibling chain");
        for (uint256 i; i < 2; ++i) {
            uint256 snap = vm.snapshotState(); // both rows sign nonce 0 of one lane
            bytes memory cd = _cd(ops[i]);
            assertEq(_wordAt(cd, w[i]), vm.parseJsonBytes32(j, msgField(ops[i], "chainUid")), "the chain word's place");
            (bool ok, bytes memory ret) = _send(_word(cd, w[i], sibling));
            assertFalse(ok, ops[i]);
            assertEq(ret, abi.encodeWithSelector(IMetaTx.MetaTxBadSignature.selector), ops[i]);
            assertEq(_stub(ops[i]).calls(), 0, ops[i]);
            assertEq(GovernanceRouter(router).mtxNonce(me, _lane(ops[i])), 0, ops[i]);
            _run(cd);
            assertEq(_stub(ops[i]).calls(), 1, ops[i]);
            vm.revertToState(snap);
        }
    }

    function _wordAt(bytes memory cd, uint256 w) internal pure returns (bytes32 v) {
        uint256 at = 4 + 32 * w;
        assembly ("memory-safe") { v := mload(add(add(cd, 32), at)) }
    }

    /// Another key's signature over the row's digest, under the row's `from`: refused, nothing forwarded.
    function test_exclude_wrongSigner_refused() public {
        string[2] memory ops = [PQZ, ZETHER];
        for (uint256 i; i < 2; ++i) {
            uint256 snap = vm.snapshotState(); // both rows sign nonce 0 of one lane
            bytes32 d = vm.parseJsonBytes32(j, domainField(ops[i], K, "digest"));
            bytes memory good = vm.parseJsonBytes(j, domainField(ops[i], K, "signature"));
            (uint8 v, bytes32 r, bytes32 s) = vm.sign(0xA11CE, d);
            bytes memory cd = _swap(_cd(ops[i]), good, abi.encodePacked(r, s, v));
            (bool ok, bytes memory ret) = _send(cd);
            assertFalse(ok, ops[i]);
            assertEq(ret, abi.encodeWithSelector(IMetaTx.MetaTxBadSignature.selector), ops[i]);
            assertEq(_stub(ops[i]).calls(), 0, ops[i]);
            _run(_cd(ops[i]));
            assertEq(_stub(ops[i]).calls(), 1, ops[i]);
            vm.revertToState(snap);
        }
    }

    /// `cd` with the one occurrence of `a` replaced by `b` (equal lengths).
    function _swap(bytes memory cd, bytes memory a, bytes memory b) internal pure returns (bytes memory out) {
        require(a.length == b.length, "lengths");
        out = bytes.concat(cd);
        uint256 found;
        for (uint256 i; i + a.length <= out.length; ++i) {
            bool m = true;
            for (uint256 k; k < a.length && m; ++k) {
                m = out[i + k] == a[k];
            }
            if (!m) continue;
            for (uint256 k; k < a.length; ++k) {
                out[i + k] = b[k];
            }
            ++found;
        }
        require(found == 1, "the signature once in the calldata");
    }

    /// The router's generic list stays empty: typed ops are outside it.
    function test_routerMtxSelectors_staysEmpty() public view {
        (bytes4[] memory s, uint8[] memory c, uint8[] memory a) = IMetaTx(router).mtxSelectors();
        assertEq(s.length + c.length + a.length, 0);
    }
}
