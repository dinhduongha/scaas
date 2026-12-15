// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {PqzCore} from "../../../src/pqz/PqzCore.sol";
import {PqzCt} from "../../../src/pqz/PqzCt.sol";
import {IPqzToken} from "../../../src/pqz/IPqzToken.sol";
import {IPqzPool} from "../../../src/pqz/pool/IPqzPool.sol";
import {
    PqzPoolOutput,
    PqzPoolRagequit,
    PqzPoolWithdrawStepA,
    PqzPoolWithdrawStepB
} from "../../../src/pqz/pool/PqzPoolTypes.sol";
import {PqzPoolTwoStepBase} from "./PqzPoolTwoStep.t.sol";

/// @notice pqz-pool L2 Task 24 (the opening-token rows of PQP-0028 and PQP-0030; CTR-PQZ-0040's blob tail): on an
///         `OFFCHAIN` opening token the payouts carry `openingTo` and `openingAuditor` and `openingsHash` is theirs: step B
///         and the hidden ragequit refuse a hash that is not (`PoolFieldForMode`) and absent openings (`BadPayload`), and the
///         landed blob holds `O_t ‖ O_a` after `R ‖ P(u_f) ‖ P(v_f)`. Step 1's absent `O_t` is Task 10's
///         `test_openingToken_emptyOpeningTo_fixedLayout`; the merged form (a `PRECOMPILE` token, no openings) is Task 14's
///         `test_openingsHash_mismatch`. UNAUDITED.
contract PqzPoolOpeningTest is PqzPoolTwoStepBase {
    /// `R` (salt, `u`, `v_t`, `v_a`, the recipient), `P(u_f)`, `P(v_f)`: where `O_t` starts in a payout blob with the auditor.
    uint256 internal constant AT = 16 + 2 * PqzCt.PKP + 3 * PqzCt.VP + 32;

    function _openingOf(uint256 seed) internal pure returns (IPqzToken.PqzOpening memory o) {
        (o.mlkemCt, o.x25519Eph, o.sealedSeed) =
        (_blob(seed, PqzCore.MLKEM_CT), keccak256(abi.encode("eph", seed)), _blob(seed + 1, PqzCore.SEALED_SEED));
    }

    function _oBytes(IPqzToken.PqzOpening memory o) internal pure returns (bytes memory) {
        return abi.encodePacked(o.mlkemCt, o.x25519Eph, o.sealedSeed);
    }

    /// A payout output from `seed` with both openings.
    function _opened(uint256 seed) internal pure returns (PqzPoolOutput memory o) {
        o = _outH(seed, true).o;
        (o.openingTo, o.openingAuditor) = (_openingOf(seed + 10), _openingOf(seed + 20));
    }

    function _hashOf(PqzPoolOutput memory o) internal pure returns (bytes32) {
        return keccak256(abi.encode(o.openingTo, o.openingAuditor));
    }

    function _ref(address t, PqzPoolWithdrawStepB memory b) internal pure returns (bytes32) {
        return keccak256(abi.encode("SCAAS-PQZ-POOL-ENTRY-V1", b.chainUid, t, b.nullifier));
    }

    function stepBExt(address t, PqzPoolWithdrawStepB memory b, PqzPoolOutput memory o) external {
        _stepB(t, b, o);
    }

    /// Step B on an opening token: `openingsHash` zero or of other openings is `PoolFieldForMode`, absent openings
    /// `BadPayload`; with theirs it lands, the blob holding `O_t ‖ O_a` (CTR-PQZ-0040) and the record consumed.
    function test_stepB_openingsHash_openingToken() public {
        address t = _opening();
        _landPub(t, _pub(t, D1, 0, 5001));
        PqzPoolWithdrawStepA memory a = _sa(t, 5010);
        _stepA(t, a);
        PqzPoolWithdrawStepB memory b = _sb(a);
        PqzPoolOutput memory o = _opened(5020);
        vm.expectRevert(IPqzPool.PoolFieldForMode.selector);
        this.stepBExt(t, b, o);
        b.openingsHash = _hashOf(_opened(5030));
        vm.expectRevert(IPqzPool.PoolFieldForMode.selector);
        this.stepBExt(t, b, o);
        PqzPoolOutput memory bare = _outH(5020, true).o;
        b.openingsHash = _hashOf(bare);
        vm.expectRevert(abi.encodeWithSelector(IPqzToken.BadPayload.selector, uint256(0))); // the absent `mlkemCt`'s length
        this.stepBExt(t, b, bare);
        b.openingsHash = _hashOf(o);
        _stepB(t, b, o);
        (,,, bool c) = _rec(t, a.nullifier);
        assertTrue(c, "lands");
        bytes memory blob = IPqzToken(t).pqzEntryBlob(_ref(t, b));
        assertEq(_slice(blob, AT, PqzCore.OPEN), _oBytes(o.openingTo), "O_t");
        assertEq(_slice(blob, AT + PqzCore.OPEN, PqzCore.OPEN), _oBytes(o.openingAuditor), "O_a");
    }

    /// The control on a token without openings: step B's `openingsHash` must be zero and the openings absent.
    function test_stepB_openingsHash_plainToken_zero() public {
        address t = _tok(true);
        _landPub(t, _pub(t, D1, 0, 5101));
        PqzPoolWithdrawStepA memory a = _sa(t, 5110);
        _stepA(t, a);
        PqzPoolWithdrawStepB memory b = _sb(a);
        PqzPoolOutput memory o = _outH(5120, true).o;
        b.openingsHash = _hashOf(o);
        vm.expectRevert(IPqzPool.PoolFieldForMode.selector);
        this.stepBExt(t, b, o);
        b.openingsHash = 0;
        _stepB(t, b, o);
    }

    /// The hidden ragequit (payout 2) on an opening token: a hash not of its openings is `PoolFieldForMode`; with theirs it
    /// lands and its blob holds `O_t ‖ O_a`.
    function test_ragequitHidden_openingsHash_openingToken() public {
        address t = _opening();
        uint64 n = _depositCount(t);
        uint32 idx = uint32(IPqzPool(t).poolNextIndex());
        _landPub(t, _pub(t, D1, 0, 5201));
        PqzPoolRagequit memory r = _rq(t, n, idx, 2, 5210);
        PqzPoolOutput memory o = _opened(5220);
        _auth(t, r);
        vm.expectRevert(IPqzPool.PoolFieldForMode.selector);
        this.rqExt(t, r, o);
        r.openingsHash = _hashOf(o);
        _land(t, r, o);
        assertEq(_kind(t, r.nullifier), 2, "lands");
        bytes memory blob =
            IPqzToken(t).pqzEntryBlob(keccak256(abi.encode("SCAAS-PQZ-POOL-ENTRY-V1", r.chainUid, t, r.nullifier)));
        assertEq(_slice(blob, AT, PqzCore.OPEN), _oBytes(o.openingTo), "O_t");
        assertEq(_slice(blob, AT + PqzCore.OPEN, PqzCore.OPEN), _oBytes(o.openingAuditor), "O_a");
    }

    function rqExt(address t, PqzPoolRagequit memory r, PqzPoolOutput memory o) external {
        IPqzPool(t).mtxPoolRagequit(r, o, P, _pqAuth(), _proved(t, r, o));
    }
}
