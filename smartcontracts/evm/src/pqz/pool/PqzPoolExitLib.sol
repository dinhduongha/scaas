// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {MessageHashUtils} from "@openzeppelin/contracts/utils/cryptography/MessageHashUtils.sol";
import {ZetherTypes} from "../../zether/ZetherTypes.sol";
import {IPqzToken} from "../IPqzToken.sol";
import {PqzCore} from "../PqzCore.sol";
import {PqzCt} from "../PqzCt.sol";
import {IPqzPool} from "./IPqzPool.sol";
import {PqzPoolStore} from "./PqzPoolStore.sol";
import {PqzPoolWithdrawLib} from "./PqzPoolWithdrawLib.sol";
import {PqzPoolDigestLib, PqzPoolOutput, PqzPoolRagequit, PqzPoolRagequitAuth, PqzPoolTyped} from "./PqzPoolTypes.sol";

/// @title The pool's exit (PQP-0030, the ragequit; PQP-0032, PQP-0033): a linked external library (PQP-0004), reached by
///        `DELEGATECALL`, so `address(this)` is the token and the state its `scaas.pqz` and `scaas.pqz.pool` namespaces. The
///        token keeps the depositor's `poolAuth`, the hooks, the proof and the public payment. **UNAUDITED.**
library PqzPoolExitLib {
    /// @notice PQP-0030's checks after §6's common ones, in order: `nf` canonical; `payout ∈ {1, 2}` (`PoolPayoutKind`);
    ///         payout 1: `amount > 0` and `out` empty (`PoolPayoutKind`); payout 2: `amount = 0` (`PoolPayoutKind`), `out`'s
    ///         lengths (`BadPayload(length)`), `openingsHash` the openings' hash on an opening token, else 0
    ///         (`PoolFieldForMode`); the deposit record in the tree (`status = 2`, `PoolCreditUnknown(depositNo)`) and its
    ///         depositor `r.depositor` (`PoolNotDepositor`); `leafIndex < nextIndex` (`PoolLeafUnknown`); the nullifier unspent
    ///         (`NullifierSpent`); payout 2: op 1's credit checks with the depositor as the recipient at `keyVersion`
    ///         (`PqzPoolWithdrawLib._creditChecks`: `StaleKeyVersion` first). Returns the digest the depositor's `poolAuth`
    ///         signs: `PqzPoolRagequitAuth(r, proofHash)` under `domain`. No association, `PAUSE` or `FREEZE` check.
    function check(PqzPoolRagequit calldata r, PqzPoolOutput calldata out, bytes32 domain, bytes32 proofHash)
        public
        view
        returns (bytes32)
    {
        PqzPoolTyped.canonical(r.nullifier);
        if (r.payout == 1) {
            if (r.amount == 0 || !_empty(out)) revert IPqzPool.PoolPayoutKind();
        } else if (r.payout == 2) {
            if (r.amount != 0) revert IPqzPool.PoolPayoutKind();
            _lengths(out);
            if (r.openingsHash != _openingsHash(out)) revert IPqzPool.PoolFieldForMode();
        } else {
            revert IPqzPool.PoolPayoutKind();
        }
        PqzPoolStore.Layout storage l = PqzPoolStore.layout();
        PqzPoolStore.Deposit storage d = l.deposits[r.depositNo];
        if (d.status != 2) revert IPqzPool.PoolCreditUnknown(r.depositNo);
        if (d.depositor != r.depositor) revert IPqzPool.PoolNotDepositor();
        if (r.leafIndex >= l.notes.nextIndex) revert IPqzPool.PoolLeafUnknown();
        if (l.spends[PqzPoolDigestLib.nfKey(r.nullifier)].kind != 0) revert IPqzPool.NullifierSpent();
        if (r.payout == 2) {
            PqzPoolWithdrawLib._creditChecks(r.depositor, r.keyVersion, PqzCore.$().auditorUA, out, r.openingsHash);
        }
        return
            MessageHashUtils.toTypedDataHash(domain, PqzPoolTyped.ctxOfRagequitAuth(PqzPoolRagequitAuth(r, proofHash)));
    }

    /// @notice PQP-0030's effects after the proof: the nullifier record (kind 2, `w = amount` on payout 1, `salt`; payout 2
    ///         `outBlob` and its `auditorEpoch`), the payout 2 credit to the depositor at `keyVersion` (`_creditPayout`, the
    ///         current auditor epoch), the spend log entry (event 2), `totalShielded −= amount` (payout 1: the token pays it to
    ///         the depositor's UA-ledger balance out of `SHIELD_POOL`), `PoolRagequit`.
    function exit(PqzPoolRagequit calldata r, PqzPoolOutput calldata out) public {
        PqzPoolStore.Layout storage l = PqzPoolStore.layout();
        bytes32 k = PqzPoolDigestLib.nfKey(r.nullifier);
        PqzPoolStore.Spend storage s = l.spends[k];
        (s.kind, s.w, s.salt) = (2, r.amount, r.salt);
        PqzCore.PqzStorage storage c = PqzCore.$();
        if (r.payout == 2) {
            bytes32 ref =
                PqzPoolWithdrawLib._creditPayout(r.depositor, r.keyVersion, r.salt, out, r.nullifier, c.auditorEpoch);
            (s.outBlob, s.auditorEpoch) = (c.entryPtr[ref], c.entryAuditorEpoch[ref]);
        } else {
            c.totalShielded -= r.amount;
        }
        l.spendKey.push(k);
        l.spendEvent.push(2);
        emit IPqzPool.PoolRagequit(r.nullifier, r.depositNo, r.leafIndex);
    }

    function _empty(PqzPoolOutput calldata o) private pure returns (bool) {
        return o.u.length == 0 && o.vRecipient.length == 0 && o.vAuditor.length == 0 && _none(o.openingTo)
            && _none(o.openingAuditor);
    }

    function _none(IPqzToken.PqzOpening calldata x) private pure returns (bool) {
        return x.mlkemCt.length == 0 && x.x25519Eph == 0 && x.sealedSeed.length == 0;
    }

    /// `out`'s packed lengths (PQP-0027's wire form): `u` `PK / 32` groups, `vRecipient` and, with the auditor copy,
    /// `vAuditor` `V / 32` groups each, else `vAuditor` empty (`BadPayload(length)`)
    function _lengths(PqzPoolOutput calldata o) private view {
        uint256 v = PqzCt.V / 32 * PqzCt.GROUP;
        bool a = PqzCore.$().auditorMode != ZetherTypes.AuditorMode.NONE;
        if (o.u.length != PqzCt.PK / 32 * PqzCt.GROUP) revert IPqzToken.BadPayload(o.u.length);
        if (o.vRecipient.length != v) revert IPqzToken.BadPayload(o.vRecipient.length);
        if (o.vAuditor.length != (a ? v : 0)) revert IPqzToken.BadPayload(o.vAuditor.length);
    }

    /// the `openingsHash` an `out` must carry: `keccak256(abi.encode(openingTo, openingAuditor))` on an opening token, else 0
    function _openingsHash(PqzPoolOutput calldata o) private view returns (bytes32) {
        return PqzCore.$().pqzOpening ? keccak256(abi.encode(o.openingTo, o.openingAuditor)) : bytes32(0);
    }
}
