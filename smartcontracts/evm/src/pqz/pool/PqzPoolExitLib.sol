// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {MessageHashUtils} from "@openzeppelin/contracts/utils/cryptography/MessageHashUtils.sol";
import {ZetherTypes} from "../../zether/ZetherTypes.sol";
import {IPqzToken} from "../IPqzToken.sol";
import {PqzCore} from "../PqzCore.sol";
import {PqzCt} from "../PqzCt.sol";
import {IRegulatedToken} from "../../regulated/IRegulatedToken.sol";
import {IUARegistry} from "../../ua/IUARegistry.sol";
import {UAKinds} from "../../ua/UAKinds.sol";
import {IPqzPool} from "./IPqzPool.sol";
import {PqzPoolStore} from "./PqzPoolStore.sol";
import {PqzPoolTree} from "./PqzPoolTree.sol";
import {PqzPoolWithdrawLib} from "./PqzPoolWithdrawLib.sol";
import {
    IPqzPoolHash,
    PqzPoolAspRoot,
    PqzPoolDigest,
    PqzPoolDigestLib,
    PqzPoolOutput,
    PqzPoolRagequit,
    PqzPoolRagequitAuth,
    PqzPoolTyped
} from "./PqzPoolTypes.sol";

/// @title The pool's exit (PQP-0030, the ragequit; PQP-0032, PQP-0033): a linked external library (PQP-0004), reached by
///        `DELEGATECALL`, so `address(this)` is the token and the state its `scaas.pqz` and `scaas.pqz.pool` namespaces. The
///        token keeps the depositor's `poolAuth`, the hooks, the proof and the public payment. Also the association tree of
///        `CHAIN_DERIVED` (PQP-0037, PQP-0009): its insert at the deposits and the exclusion. **UNAUDITED.**
library PqzPoolExitLib {
    uint8 internal constant CHAIN_DERIVED = 1;
    uint8 internal constant NAMED_ASP = 2;
    /// PQP-0011's tag of the association leaf `H_5(label)`
    uint8 internal constant TAG_ASP = 5;
    uint8 internal constant TAG_LABEL = 6;

    /// @notice §6's pool signature check, module O's `_poolAuth` (its code out of the module's size, T26r-1): `ua` a
    ///         CTR-PQZ-0012 holder (`PqzCore._keyOf`, else `UAPqzHolder`), then `registry.requireAuthorized(ua,
    ///         PURPOSE_PQZ_POOL, digest, auth)`, a refusal `AuthRejected`, a starved check `UAVerifyGas`.
    function poolAuth(address registry, bytes32 ua, bytes32 digest, IUARegistry.UASig calldata auth) external view {
        (, address ptr, bool proven) = PqzCore._keyOf(registry, ua);
        if (!PqzCore._usable(proven, ptr)) revert IUARegistry.UAPqzHolder(ua);
        uint256 g = gasleft();
        try IUARegistry(registry).requireAuthorized(ua, PqzPoolTyped.PURPOSE_PQZ_POOL, digest, auth) {}
        catch (bytes memory err) {
            if (
                (err.length == 4 && bytes4(err) == UAKinds.UAVerifyGas.selector)
                    || (err.length == 0 && gasleft() < g / 63)
            ) {
                revert UAKinds.UAVerifyGas();
            }
            revert IPqzToken.AuthRejected();
        }
    }

    /// @notice The association leaf `H_5(H_6(π; n))` of deposit `n` into the association tree (`CHAIN_DERIVED`): where
    ///         `poolAssocStep() = 1` `APPEND` on its frontier (step 1 and the public deposit, in `depositNo` order); where 2
    ///         the stored-node write at index `n` (step 2 and the public deposit), none for an excluded record (PQP-0037).
    ///         op 13 where `op`, else the library at `hash`. The token calls it only where the step is the tree's.
    function assocInsert(uint64 n, bool op, address hash) public {
        PqzPoolStore.Layout storage l = PqzPoolStore.layout();
        if (l.deposits[n].excluded) return;
        PqzPoolDigest memory leaf = assocLeaf(l, n, hash);
        uint8 m = l.config.hashMatrix;
        if (l.assocStep == 1) PqzPoolTree.append(l.assoc, leaf, m, op, hash);
        else PqzPoolTree.pathWrite(l.assoc, l.assocNodes, n, leaf, m, op, hash, false);
    }

    /// @notice PQP-0037's exclusion after `freeze`'s pair (the token's), in order: the pool on (`PoolDisabled`);
    ///         `CHAIN_DERIVED` (`PoolFieldForMode`); `ref ≠ 0` (`RefRequired`); `depositNo < depositCount`
    ///         (`PoolCreditUnknown`); not excluded (`PoolAlreadyExcluded`); every `path` digest canonical
    ///         (`PoolNotCanonical`); where `poolAssocStep() = 1` 32 siblings reproducing the stored root, then the second path
    ///         and the frontier repair (`PqzPoolTree.excludeFrontier`); where 2 `path` empty (`PoolPathMismatch`) and, for a
    ///         leaf in the tree, the stored-node write of `0^8`. A leaf in the tree: `assocEpoch + 1`, the window restarted
    ///         from the new root; every record `excluded = true`, `PoolExcluded`.
    function exclude(uint64 depositNo, bytes32 ref, PqzPoolDigest[] calldata path, bool op, address hash) public {
        PqzPoolStore.Layout storage l = PqzPoolStore.layout();
        if (!l.on) revert IPqzPool.PoolDisabled();
        if (l.config.associationMode != CHAIN_DERIVED) revert IPqzPool.PoolFieldForMode();
        if (ref == 0) revert IRegulatedToken.RefRequired();
        if (depositNo >= l.depositCount) revert IPqzPool.PoolCreditUnknown(depositNo);
        PqzPoolStore.Deposit storage d = l.deposits[depositNo];
        if (d.excluded) revert IPqzPool.PoolAlreadyExcluded();
        uint8 m = l.config.hashMatrix;
        bool inTree = l.assocStep == 1 || d.status == 2;
        if (l.assocStep == 1) {
            PqzPoolTree.excludeFrontier(l.assoc, depositNo, assocLeaf(l, depositNo, hash), path, m, op, hash);
        } else {
            for (uint256 i; i < path.length; ++i) {
                PqzPoolTyped.canonical(path[i]);
            }
            if (path.length != 0) revert PqzPoolTree.PoolPathMismatch();
            PqzPoolDigest memory z;
            if (inTree) PqzPoolTree.pathWrite(l.assoc, l.assocNodes, depositNo, z, m, op, hash, true);
        }
        if (inTree) l.assocEpoch += 1;
        (d.excluded, d.excludeRef) = (true, ref);
        emit IPqzPool.PoolExcluded(depositNo, ref);
    }

    /// @notice PQP-0038's check after §6's common ones: `NAMED_ASP` (`PoolFieldForMode`), then `root` canonical
    ///         (`PoolNotCanonical`, as the struct's `ctx` is built). Returns the pool's `aspUA` and the digest its `auth`
    ///         signs: `PqzPoolAspRoot` under `domain`.
    function aspRoot(PqzPoolAspRoot calldata a, bytes32 domain) public view returns (bytes32, bytes32) {
        PqzPoolStore.Layout storage l = PqzPoolStore.layout();
        if (l.config.associationMode != NAMED_ASP) revert IPqzPool.PoolFieldForMode();
        return (l.config.aspUA, MessageHashUtils.toTypedDataHash(domain, PqzPoolTyped.ctxOfAspRoot(a)));
    }

    /// @notice PQP-0011's association leaf of deposit `n`: `H_5(H_6(π; n))`, by the pool hash at `hash`
    function assocLeaf(PqzPoolStore.Layout storage l, uint64 n, address hash)
        internal
        view
        returns (PqzPoolDigest memory)
    {
        uint256[6] memory pi;
        for (uint256 i; i < 6; ++i) {
            pi[i] = l.pi[i];
        }
        uint256[] memory x = new uint256[](1);
        x[0] = n;
        uint256[8] memory label = IPqzPoolHash(hash).sponge(TAG_LABEL, pi, x);
        x = new uint256[](8);
        for (uint256 i; i < 8; ++i) {
            x[i] = label[i];
        }
        return PqzPoolDigestLib.pack(IPqzPoolHash(hash).sponge(TAG_ASP, pi, x));
    }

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
            (s.outBlob, s.auditorEpoch) = (c.entryPtr[ref].blob, c.entryAuditorMeta[ref].epoch);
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
