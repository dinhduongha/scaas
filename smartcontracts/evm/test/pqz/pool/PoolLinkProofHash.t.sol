// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {Vm} from "forge-std/Vm.sol";
import {IFactoryToken} from "../../../src/factory/IFactoryToken.sol";
import {IPqzToken} from "../../../src/pqz/IPqzToken.sol";
import {IPqzPool} from "../../../src/pqz/pool/IPqzPool.sol";
import {
    PqzPoolDigest,
    PqzPoolLinkOpen,
    PqzPoolLinkRecord,
    PqzPoolWithdraw,
    PqzPoolWithdrawStepA,
    PqzPoolWithdrawStepB
} from "../../../src/pqz/pool/PqzPoolTypes.sol";
import {EnvKit} from "../../helpers/EnvKit.sol";
import {nid} from "../../helpers/Ids.sol";
import {PqzPoolLinkBase} from "./PqzPoolLink.t.sol";

/// @notice PFS-0031 (spec 2026-12-27-payment-from-state.md) on `OFFCHAIN` tokens: a landed link's record holds the hash of the
///         proof its verdict was required for and that verdict's verifier epoch, no other pool operation writes the link's record,
///         and `verifierAt` names the verifier of every epoch. On a `PRECOMPILE` token the hash alone is kept (CTR-PQZ-0082):
///         `PqzPoolLink.t.sol:test_statement_rows`. UNAUDITED.
contract PoolLinkProofHashTest is PqzPoolLinkBase {
    /// A verifier is transferred and revoked by the token's admin.
    function _cfg(uint256 maxShielded) internal view override returns (IFactoryToken.TokenConfig memory c) {
        c = super._cfg(maxShielded);
        c.admin = nid(ownerA);
    }

    function _record(address t, PqzPoolDigest memory nf) internal view returns (PqzPoolLinkRecord memory) {
        return IPqzPool(t).poolLink(nf);
    }

    function _none(address t, PqzPoolDigest memory nf, string memory when) internal view {
        PqzPoolLinkRecord memory r = _record(t, nf);
        assertTrue(r.proofHash == 0 && r.pqzVerifierEpoch == 0, when);
    }

    /// Links `nf`; the record against the call's `PqzVerified`: its proof hash, never the statement's, and its epoch, whose row is
    /// the verifier it names.
    function _linkAndRead(address t, PqzPoolDigest memory nf, uint256 seed) internal returns (uint32 epoch) {
        Lk memory k = _lk(seed);
        PqzPoolLinkOpen memory o = _lo(t, nf, k.k);
        vm.recordLogs();
        _link(t, o, k.k);
        Vm.Log[] memory ls = vm.getRecordedLogs();
        uint256 n;
        for (uint256 i; i < ls.length; ++i) {
            if (ls[i].emitter != t || ls[i].topics[0] != IPqzToken.PqzVerified.selector) continue;
            (bytes32 sh, bytes32 ph, bytes32 verifier, uint32 e) =
                abi.decode(ls[i].data, (bytes32, bytes32, bytes32, uint32));
            PqzPoolLinkRecord memory r = _record(t, nf);
            assertEq(ph, keccak256(P), "control: the event's proof hash");
            assertTrue(sh != ph, "control: the two hashes differ");
            assertEq(r.proofHash, ph, "the record keeps the proof's hash");
            assertEq(r.pqzVerifierEpoch, e, "the record keeps the verdict's epoch");
            assertEq(IPqzToken(t).verifierAt(e), verifier, "the epoch's row is the verifier that signed");
            (epoch, n) = (e, n + 1);
        }
        assertEq(n, 1, "one verdict");
    }

    function _setVerifier(address t, bytes32 next) internal {
        bytes32 uid = EnvKit.codeUidOf(t);
        vm.prank(ownerA);
        IPqzToken(t).pqzSetVerifier(next, uid);
        IPqzToken.PqzVerifyConfig memory c = IPqzToken(t).pqzVerifyConfig();
        if (c.verifier != next) {
            vm.warp(c.eta);
            vm.prank(ownerA);
            IPqzToken(t).pqzSetVerifier(next, uid);
        }
        assertEq(IPqzToken(t).pqzVerifyConfig().verifier, next, "control: transferred");
    }

    function test_link_keepsProofHash_noOtherOpDoes() public {
        address t = _lt();
        PqzPoolWithdraw memory w = _wl(t, 900);
        _withdraw(t, w);
        _none(t, w.nullifier, "a withdraw writes neither");
        PqzPoolWithdrawStepA memory a = _al(t, 910);
        _stepA(t, a);
        _none(t, a.nullifier, "step A writes neither");
        assertEq(_linkAndRead(t, a.nullifier, 920), 0, "the creation's epoch");
        _none(t, w.nullifier, "another link's record");
        bytes memory landed = abi.encode(_record(t, a.nullifier));
        PqzPoolWithdrawStepB memory b = _sb(a);
        Out memory y = _outH(930, true);
        IPqzToken.PqzSignedVerdict memory v = _proveB(t, b, y.o);
        IPqzPool(t).mtxPoolWithdrawStepB(b, y.o, P, v);
        assertEq(abi.encode(_record(t, a.nullifier)), landed, "step B leaves the link's record");
    }

    function test_refusedLink_leavesNone() public {
        address t = _lt();
        PqzPoolWithdraw memory w = _wl(t, 940);
        _withdraw(t, w);
        Lk memory k = _lk(950);
        PqzPoolLinkOpen memory o = _lo(t, w.nullifier, k.k);
        IPqzToken.PqzSignedVerdict memory v = _proveL(t, o, k.k);
        vm.expectRevert(abi.encodeWithSelector(IPqzToken.PqzVerdictMismatch.selector, uint8(4)));
        IPqzPool(t).mtxPoolLink(o, k.k, hex"c0fff0", v);
        _none(t, w.nullifier, "refused");
        IPqzPool(t).mtxPoolLink(o, k.k, P, v); // the control
        assertEq(_record(t, w.nullifier).proofHash, keccak256(P));
    }

    /// The creation, two transfers, a revocation and a transfer after it: every epoch's verifier, and every link's.
    function test_verifierAt_everyEpoch() public {
        address t = _lt();
        bytes32[5] memory want = [_offVerifier(), nid(address(0x0FF1)), nid(address(0x0FF2)), 0, nid(address(0x0FF4))];
        PqzPoolDigest[3] memory nf;
        for (uint256 i; i < 3; ++i) {
            PqzPoolWithdraw memory w = _wl(t, 1000 + 10 * i);
            _withdraw(t, w);
            nf[i] = w.nullifier;
        }
        for (uint32 e; e < 3; ++e) {
            if (e != 0) _setVerifier(t, want[e]);
            assertEq(_linkAndRead(t, nf[e], 1100 + e), e, "the epoch in force at the link");
            assertEq(IPqzToken(t).verifierAt(e + 1), 0, "no row of an epoch not reached");
        }
        bytes32 uid = EnvKit.codeUidOf(t);
        vm.prank(ownerA);
        IPqzToken(t).pqzRevokeVerifier(uid);
        _setVerifier(t, want[4]);
        assertEq(IPqzToken(t).pqzVerifyConfig().pqzVerifierEpoch, 4);
        for (uint32 e; e < 5; ++e) {
            assertEq(IPqzToken(t).verifierAt(e), want[e], "each epoch's verifier stays");
        }
        for (uint32 e; e < 3; ++e) {
            assertEq(_record(t, nf[e]).pqzVerifierEpoch, e, "each link's epoch stays");
        }
    }
}
