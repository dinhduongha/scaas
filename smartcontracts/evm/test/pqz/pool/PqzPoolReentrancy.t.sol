// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {IUARegistry} from "../../../src/ua/IUARegistry.sol";
import {IMetaTx} from "../../../src/metatx/IMetaTx.sol";
import {IGovernance} from "../../../src/governance/IGovernance.sol";
import {GovernanceBits} from "../../../src/governance/GovernanceBits.sol";
import {PqzCt} from "../../../src/pqz/PqzCt.sol";
import {PqzSafety} from "../../../src/pqz/PqzSafety.sol";
import {PqzSet} from "../../../src/pqz/PqzSet.sol";
import {IPqzToken} from "../../../src/pqz/IPqzToken.sol";
import {NormalPqzToken} from "../../../src/pqz/NormalPqzToken.sol";
import {IPqzPool} from "../../../src/pqz/pool/IPqzPool.sol";
import {
    PqzPoolAspRoot,
    PqzPoolDigest,
    PqzPoolLink,
    PqzPoolLinkOpen,
    PqzPoolNoteIn,
    PqzPoolOutput,
    PqzPoolPublicDeposit,
    PqzPoolRagequit,
    PqzPoolTyped,
    PqzPoolWithdraw,
    PqzPoolWithdrawHidden,
    PqzPoolWithdrawStepA,
    PqzPoolWithdrawStepB
} from "../../../src/pqz/pool/PqzPoolTypes.sol";
import {MessageHashUtils} from "@openzeppelin/contracts/utils/cryptography/MessageHashUtils.sol";
import {EnvKit} from "../../helpers/EnvKit.sol";
import {nid} from "../../helpers/Ids.sol";
import {noVerdict} from "../helpers/PqzVerdicts.sol";
import {PqzPoolAssocBase} from "./PqzPoolAssoc.t.sol";

/// @notice What an entry's own external call reaches (`vm.mockFunction`): it calls `token` with `payload`, demands that the
///         refusal is exactly `want`, then answers as the callee does: by `through`'s code (the precompile stand-in's, on
///         its own storage), or with nothing (`requireAuthorized`'s acceptance). Every value is immutable: the callee is
///         reached by STATICCALL too, where a guard that is not held fails as a write would (an empty revert), not `want`.
contract PqzPoolReenter {
    address internal immutable TOKEN;
    bytes4 internal immutable WANT;
    address internal immutable PAYLOAD;
    address internal immutable THROUGH;

    error NotRefused(bytes ret);

    constructor(address token, bytes4 want, address payload, address through) {
        (TOKEN, WANT, PAYLOAD, THROUGH) = (token, want, payload, through);
    }

    fallback() external {
        (bool ok, bytes memory ret) = TOKEN.call(PAYLOAD.code);
        if (ok || ret.length != 4 || bytes4(ret) != WANT) revert NotRefused(ret);
        if (THROUGH == address(0)) return;
        (ok, ret) = THROUGH.delegatecall(msg.data);
        assembly ("memory-safe") {
            if iszero(ok) { revert(add(ret, 32), mload(ret)) }
            return(add(ret, 32), mload(ret))
        }
    }
}

/// @notice One transaction of three calls into `token`: the entry lands, the same call again is refused (its nullifier,
///         record or nonce is spent), and a guarded write lands after both, so the transient guard is left clear by an
///         entry that returned and by one that reverted. `isolate` makes this contract's call one transaction.
contract PqzPoolThrice {
    function run(address token, bytes calldata cd) external returns (bool first, bytes memory second, bool third) {
        (first,) = token.call(cd);
        bool ok;
        (ok, second) = token.call(cd);
        require(!ok && bytes4(second) != IMetaTx.Reentrancy.selector, "the second call");
        (third,) = token.call(abi.encodeCall(IMetaTx.cancelNonce, (1)));
    }
}

/// @notice Review A-6 (PQP-0124, plan Part C): each state-writing pool entry is called again **from inside its own
///         execution**, by the external call it makes itself (the registry's `requireAuthorized` on an `OFFCHAIN` token and at
///         the signed entries; the precompile's op 10 and op 13 `PATH` where the entry asks no registry), and the second
///         call is `Reentrancy()`. Positive control: the same run demanding another error is refused, so the callback ran.
///         Disarmed, the call lands, and the guard is clear in the same transaction after the success and after a revert.
///         Mutants: `<entry>-own-guard-dropped` on the face. UNAUDITED.
contract PqzPoolReentrancyTest is PqzPoolAssocBase {
    PqzPoolThrice internal thrice;

    function setUp() public override {
        super.setUp();
        thrice = new PqzPoolThrice();
    }

    // ------------------------------------------------------------------ the harness

    /// The calls of `callee` matching `sel` reach `to`'s code (`to = callee`: the callee itself, disarmed).
    function _arm(address t, bytes memory cd, address callee, bytes memory sel, bytes4 want, address through) internal {
        address payload = address(uint160(uint256(keccak256(cd))));
        vm.etch(payload, cd);
        vm.mockFunction(callee, address(new PqzPoolReenter(t, want, payload, through)), sel);
    }

    function _reenterRow(address t, bytes memory cd, address callee, bytes memory sel, address through) internal {
        uint256 s = vm.snapshotState();
        _arm(t, cd, callee, sel, bytes4(0xdeadbeef), through);
        (bool ok,) = _direct(t, cd);
        assertFalse(ok, "the control: the callback ran, its refusal is not another error");
        _arm(t, cd, callee, sel, IMetaTx.Reentrancy.selector, through);
        bytes memory ret;
        (ok, ret) = _direct(t, cd);
        assertTrue(ok, string.concat("the callback is Reentrancy(): ", vm.toString(ret)));
        vm.revertToState(s);
        vm.mockFunction(callee, through == address(0) ? address(new PqzPoolAnswerNothing()) : callee, sel);
        (bool first,, bool third) = thrice.run(t, cd);
        assertTrue(first, "disarmed, the call lands");
        assertTrue(third, "the guard is clear after a success and after a revert, in the same transaction");
        vm.mockFunction(callee, callee, sel);
    }

    /// From `thrice`'s address: an entry by role (`poolExclude`) reads its caller.
    function _direct(address t, bytes memory cd) internal returns (bool, bytes memory) {
        vm.prank(address(thrice));
        return t.call(cd);
    }

    function _authRow(address t, bytes memory cd) internal {
        _reenterRow(t, cd, address(reg), abi.encodePacked(IUARegistry.requireAuthorized.selector), address(0));
    }

    /// An `OFFCHAIN` two-step token; its tree on the Solidity path.
    function _offTok() internal returns (address t) {
        t = _make(V(4, true, 0, ALL, false, false, false));
    }

    // ------------------------------------------------------------------ the entries

    function test_ownReentry_mtxPoolDepositHidden() public {
        address t = _offTok();
        IPqzToken.PqzTransferArgs memory a = _sinkArgs(t, 10, false);
        IPqzToken.PqzSignedVerdict memory v = _verdictFor(t, _stmt(t, a, _c(11), _dEmpty()), P);
        _authRow(t, abi.encodeCall(IPqzPool.mtxPoolDepositHidden, (a, _c(11), _dEmpty(), P, _pqAuth(), "", v)));
    }

    function test_ownReentry_mtxPoolDepositComplete() public {
        address t = _offTok();
        PqzPoolNoteIn memory n = _n(t, _step1(t, 20), _c(21));
        _authRow(t, abi.encodeCall(IPqzPool.mtxPoolDepositComplete, (n, P, _proved(t, n))));
    }

    function test_ownReentry_mtxPoolDepositPublic() public {
        address t = _offTok();
        PqzPoolPublicDeposit memory p = _pub(t, D1, 0, 30);
        _give(t, alice, uint256(D1) * SCALE);
        _authRow(t, abi.encodeCall(IPqzPool.mtxPoolDepositPublic, (p, _pqAuth())));
    }

    function test_ownReentry_mtxPoolWithdraw() public {
        address t = _offTok();
        _landPub(t, _pub(t, D1, 0, 40));
        PqzPoolWithdraw memory w = _w(t, 41);
        _authRow(t, abi.encodeCall(IPqzPool.mtxPoolWithdraw, (w, P, _provedW(t, w))));
    }

    function test_ownReentry_mtxPoolLink() public {
        address t = _make(V(4, true, 0, ALL, false, true, true)); // the auditor link
        _landPub(t, _pub(t, D1, 0, 50));
        PqzPoolWithdraw memory w = _w(t, 51);
        w.linkCommit = _c(56);
        _withdraw(t, w);
        (PqzPoolLinkOpen memory o, PqzPoolLink memory k) = _lk(t, w.nullifier);
        IPqzToken.PqzSignedVerdict memory v = _poolVerdict(t, IPqzPool(t).poolLinkStatement(o, k), P);
        _authRow(t, abi.encodeCall(IPqzPool.mtxPoolLink, (o, k, P, v)));
    }

    function _lk(address t, PqzPoolDigest memory nf)
        internal
        view
        returns (PqzPoolLinkOpen memory o, PqzPoolLink memory k)
    {
        k = PqzPoolLink(PqzCt.packMem(_blob(60, PqzCt.PK)), PqzCt.packMem(_blob(61, PqzCt.V)));
        (o.chainUid, o.token, o.nullifier, o.linkHash) = (EnvKit.codeUidOf(t), t, nf, keccak256(abi.encode(k)));
        (o.feeRecipient, o.validUntilBlock) = (_feeTo(), uint64(_vub()));
    }

    /// Step A, then step B of its record.
    function test_ownReentry_mtxPoolWithdrawSteps() public {
        address t = _offTok();
        _landPub(t, _pub(t, D1, 0, 70));
        PqzPoolWithdrawStepA memory a;
        (a.chainUid, a.token, a.root) = (EnvKit.codeUidOf(t), t, _root(t));
        (a.nullifier, a.changeLeaf, a.salt) = (_c(71), _c(72), bytes16(uint128(71)));
        (a.recipient, a.cw, a.wMemo, a.validUntilBlock) = (bob, _c(73), bytes8(uint64(500)), uint64(_vub()));
        IPqzToken.PqzSignedVerdict memory v = _poolVerdict(t, IPqzPool(t).poolStepAStatement(a), P);
        _authRow(t, abi.encodeCall(IPqzPool.mtxPoolWithdrawStepA, (a, P, v)));
        assertEq(_kind(t, a.nullifier), 3, "step A recorded");
        PqzPoolWithdrawStepB memory b;
        (b.chainUid, b.token, b.nullifier, b.validUntilBlock) = (EnvKit.codeUidOf(t), t, a.nullifier, uint64(_vub()));
        PqzPoolOutput memory o = _outR(75, false).o;
        v = _poolVerdict(t, IPqzPool(t).poolStepBStatement(b, o), P);
        _authRow(t, abi.encodeCall(IPqzPool.mtxPoolWithdrawStepB, (b, o, P, v)));
    }

    function test_ownReentry_mtxPoolRagequit() public {
        address t = _offTok();
        _landPub(t, _pub(t, D1, 0, 80));
        PqzPoolRagequit memory r = _rq(t, 0, 0, 1, 81);
        IPqzToken.PqzSignedVerdict memory v = _proved(t, r, _none());
        _authRow(t, abi.encodeCall(IPqzPool.mtxPoolRagequit, (r, _none(), P, _pqAuth(), v)));
    }

    function test_ownReentry_mtxPoolPostAspRoot() public {
        address t = _make(V(4, true, 0, NAMED, false, false, false));
        PqzPoolAspRoot memory a =
            PqzPoolAspRoot(EnvKit.codeUidOf(t), t, _c(90), 0, NormalPqzToken(t).mtxNonce(carol, 0), uint64(_vub()));
        _authRow(t, abi.encodeCall(IPqzPool.mtxPoolPostAspRoot, (a, _pqAuth())));
    }

    /// The merged form asks the precompile only (`PRECOMPILE`, op 10): the callback comes from there.
    function test_ownReentry_mtxPoolWithdrawHidden() public {
        vm.skip(!PqzSet.POOL_MERGED_WITHDRAW);
        address m = _make(V(4, false, 0, ALL, true, false, true));
        MerkleRow memory row = _merkleRows(PqzSet.NAME, "append-seq", "mds")[0];
        pq.loadRow(row.input, row.output);
        PqzPoolWithdrawHidden memory w;
        (w.chainUid, w.token, w.root, w.nullifier) = (EnvKit.codeUidOf(m), m, _root(m), _c(100));
        (w.changeLeaf.w0, w.changeLeaf.w1) =
        (uint256(bytes32(_slice(row.input, 32, 32))), uint256(bytes32(_slice(row.input, 64, 32))));
        (w.salt, w.recipient, w.validUntilBlock) = (bytes16(uint128(100)), bob, uint64(_vub()));
        PqzPoolOutput memory o = _outR(101, true).o;
        bytes memory st = IPqzPool(m).poolWithdrawHiddenStatement(w, o);
        pq.accept(abi.encodePacked(uint8(10), uint32(st.length), st, P));
        bytes memory cd = abi.encodeCall(IPqzPool.mtxPoolWithdrawHidden, (w, o, P, noVerdict()));
        _reenterRow(m, cd, PqzSafety.PQZ, abi.encodePacked(uint8(10), bytes3(uint24(st.length >> 8))), _calleeCode());
    }

    /// The exclusion asks the precompile's op 13 `PATH` (a `PRECOMPILE` `CHAIN_DERIVED` token), the caller by its own role.
    function test_ownReentry_poolExclude() public {
        address f = _rowTok(_fixChain(0));
        _kitReset(0);
        _kitSet(0, _aleaf(f, 0));
        _kitSet(1, _aleaf(f, 1));
        IGovernance.GrantTerms memory g;
        (g.max, g.maxUses) = (type(uint128).max, 100);
        bytes32 uid = EnvKit.codeUidOf(f);
        for (uint256 i; i < 2; ++i) {
            vm.prank(ownerA);
            IGovernance(f).setGrant(GovernanceBits.FREEZE, nid(address(thrice)), g, uid);
            vm.warp(block.timestamp + 1 days);
        }
        bytes memory cd = abi.encodeCall(IPqzPool.poolExclude, (0, REF, _pathFor(f, 0), uid));
        _reenterRow(f, cd, PqzSafety.PQZ, hex"0d000100", _calleeCode());
    }

    /// The stand-in's code at an address of its own: the callee's delegate, on the precompile address's storage.
    function _calleeCode() internal returns (address a) {
        a = makeAddr("stand-in code");
        vm.etch(a, PqzSafety.PQZ.code);
    }
}

/// The disarmed answer of `requireAuthorized`: an acceptance.
contract PqzPoolAnswerNothing {
    fallback() external {}
}
