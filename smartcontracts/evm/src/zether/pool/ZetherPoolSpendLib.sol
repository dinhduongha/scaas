// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {SSTORE2} from "../../common/SSTORE2.sol";
import {ChainEnvCode} from "../../factory/ChainEnvCode.sol";
import {ENV_ZETHER_POOL} from "../../factory/IFactoryToken.sol";
import {IAdmin} from "../../governance/IAdmin.sol";
import {IUARegistry} from "../../ua/IUARegistry.sol";
import {IZetherToken} from "../IZetherToken.sol";
import {ZetherLib} from "../ZetherLib.sol";
import {ZetherTypes} from "../ZetherTypes.sol";
import {IZetherPool} from "./IZetherPool.sol";
import {IZetherPoolVerifier} from "./IZetherPoolVerifier.sol";
import {ZetherPoolLib} from "./ZetherPoolLib.sol";
import {ZetherPoolStore} from "./ZetherPoolStore.sol";
import {ZetherPoolTypes} from "./ZetherPoolTypes.sol";

/// @title The Zether pool's spends (anonymity contract spec §5.3, §5.4, §5.7): the public withdraw with its auditor
///        link, the hidden-amount withdraw with its credit, and the ragequit, each entry's checks and finish public
///        (linked, reached by module O under the token's DELEGATECALL). Split from `ZetherPoolLib` by flow (controller
///        call 32): each entry calls one library and neither library calls the other; the shared helpers are
///        `ZetherPoolLib`'s internal functions, compiled into both. UNAUDITED.
library ZetherPoolSpendLib {
    uint256 private constant R = ZetherPoolTypes.R;

    // ------------------------------------------------------------------ the withdraw (ZAP-0019 to ZAP-0021), module O
    // `withdrawChecks` and `withdrawFinish` are forwarded by the token (CTR-ZTH-0094): they read `mtxPoolWithdraw`'s own
    // arguments and, the second, a tail word the token appends (its domain separator).

    /// ZAP-0020 (1)'s pool checks (§5's common checks): the pool on (`PoolDisabled`), `chainUid_` the token's
    /// (`IAdmin.ChainUidMismatch(expected, got)`), the entry's expiry (`Expired`). The token's `PAUSE` follows.
    function withdrawOpen(bytes32 chainUid_, uint64 validUntilBlock) public view {
        if (!ZetherPoolStore.$().poolOn) revert IZetherPool.PoolDisabled();
        bytes32 u = ChainEnvCode.chainUid();
        if (chainUid_ != u) revert IAdmin.ChainUidMismatch(u, chainUid_);
        if (block.number > validUntilBlock) revert IZetherPool.Expired(validUntilBlock);
    }

    /// ZAP-0020 (3) to (6), in order, after the payees the token checked: `nullifier` and `changeLeaf` below `r`
    /// (`NotAField`); a free slot for the change (`TreeFull`, ZAP-0069); `root` in the window (`UnknownRoot`); `aspRoot`
    /// zero under `ALL` (`AspRootForbidden`), else in the association window (`CHAIN_DERIVED`) or the ASP's (`NAMED_ASP`)
    /// (`UnknownAspRoot`); `nullifier` unspent (`NullifierSpent`); a delivery only under `CREATOR` (`DeliveryForbidden`),
    /// well formed (ZAP-0055); the auditor link present exactly when the token's `auditorLink` is on (absent: the all-zero
    /// form; `AuditorLinkRequired`, `AuditorLinkForbidden`). Every read before the verify, so a stale proof costs no
    /// pairing.
    function withdrawChecks(
        ZetherPoolTypes.ZetherPoolWithdraw calldata w,
        ZetherPoolTypes.ZetherPoolDelivery calldata delivery,
        ZetherPoolTypes.ZetherPoolAuditorLink calldata link,
        bytes calldata
    ) public view {
        _spendChecks(w.nullifier, w.changeLeaf, 0, w.root, w.aspRoot, delivery, link);
    }

    /// ZAP-0020 (8) and ZAP-0021's pool effects: the proof under the token's withdraw key over `(root, nullifier,
    /// changeLeaf, amount, fee, ctx, poolId)` and, with association, `aspRoot` (`BadProof`, `PrecompileMissing`), `ctx`
    /// from the statement digest (ZAP-0019) under the tail's domain separator; then the nullifier's record (kind 1) and
    /// the spend log, the change leaf (a zero change too), the delivery of the change, on `ZETHER` `[amount]G` into the
    /// recipient's pending, `totalShielded` lowered by what leaves the shielded side (`amount + fee` on `PUBLIC`, `fee`
    /// on `ZETHER`, ZAP-0014), `PoolWithdrawn`. With the token's auditor link the proof also takes `link.cCp`, then the
    /// link's Σ (`BadAuditorLink`) and its opening PoK (`BadOpeningPok`), and the link record is stored (`_link`). The
    /// token moves the public units after.
    function withdrawFinish(
        ZetherPoolTypes.ZetherPoolWithdraw calldata w,
        ZetherPoolTypes.ZetherPoolDelivery calldata delivery,
        ZetherPoolTypes.ZetherPoolAuditorLink calldata link,
        bytes calldata proof
    ) public {
        ZetherPoolStore.Layout storage l = ZetherPoolStore.$();
        bytes32 digest = ZetherPoolLib._withdrawCtxDigest(ZetherPoolLib._tailWord(), w, delivery, link, l.auditorLink);
        _withdrawVerify(l, w, link, ZetherPoolLib._ctx(digest), proof);
        if (l.auditorLink) {
            ZetherPoolLib.Bases memory b =
                ZetherPoolLib._keyBases(ZetherPoolLib._set(), ZetherPoolLib._withdrawId(false), 0);
            _linkSigma(digest, b, link);
            _linkKeep(l, w.nullifier, digest, b, link, proof);
        }
        _withdrawEffects(l, w, delivery);
    }

    // ------------------------------------------------------------------ the hidden-amount withdraw (ZAP-0061 to ZAP-0063)
    // `withdrawHiddenChecks` and `withdrawHiddenFinish` are forwarded by the token (CTR-ZTH-0094): they read
    // `mtxPoolWithdrawHidden`'s own arguments and, the second, a tail word the token appends (its domain separator).

    /// ZAP-0062 (3) to (7), in order, after the token's (1) and (2): the spend checks (`_spendChecks`, `wMemo` below `r`
    /// too); the auditor copy by the token's `auditorMode` (`FULL` both `cWa`, `dWa` not `O`, `NONE` both `O`, `OPTIONAL`
    /// both or neither; `PoolAuditorCopy`); `dW` and `cCpW` not `O` (`BadCredit`).
    function withdrawHiddenChecks(
        ZetherPoolTypes.ZetherPoolWithdrawHidden calldata w,
        ZetherPoolTypes.ZetherPoolCredit calldata credit,
        ZetherPoolTypes.ZetherPoolCreditSigma calldata,
        ZetherPoolTypes.ZetherPoolDelivery calldata delivery,
        ZetherPoolTypes.ZetherPoolAuditorLink calldata link,
        bytes calldata
    ) public view {
        _spendChecks(w.nullifier, w.changeLeaf, w.wMemo, w.root, w.aspRoot, delivery, link);
        ZetherTypes.AuditorMode m = ZetherLib.$().auditorMode;
        (bool a, bool b) = (!ZetherPoolLib._isO(credit.cWa), !ZetherPoolLib._isO(credit.dWa));
        if (m == ZetherTypes.AuditorMode.FULL ? !(a && b) : m == ZetherTypes.AuditorMode.NONE ? a || b : a != b) {
            revert IZetherPool.PoolAuditorCopy();
        }
        if (ZetherPoolLib._isO(credit.dW) || ZetherPoolLib._isO(credit.cCpW)) revert IZetherPool.BadCredit();
    }

    /// ZAP-0062 (9) and ZAP-0063: the proof under the token's hidden-withdraw key over `(root, nullifier, changeLeaf,
    /// wMemo, fee, ctx, poolId)` and, with association, `aspRoot`, its commitments `cCpW` then, with the auditor link,
    /// `link.cCp` (`BadProof`, `PrecompileMissing`), `ctx` from the statement digest (ZAP-0061) under the tail's domain
    /// separator; the link's Σ (`BadAuditorLink`); the credit's Σ under the recipient's registered key `Y_rcpt` (read by
    /// `keyOf`, never from calldata), the token's auditor key and `auditorEpoch` (`BadCreditSigma`); the opening PoKs of
    /// `cCpW` (role 2) and of `link.cCp` (role 3) (`BadOpeningPok`). Then the effects (`_withdrawHiddenEffects`). The
    /// token pays the fee after.
    function withdrawHiddenFinish(
        ZetherPoolTypes.ZetherPoolWithdrawHidden calldata w,
        ZetherPoolTypes.ZetherPoolCredit calldata credit,
        ZetherPoolTypes.ZetherPoolCreditSigma calldata sigma,
        ZetherPoolTypes.ZetherPoolDelivery calldata delivery,
        ZetherPoolTypes.ZetherPoolAuditorLink calldata link,
        bytes calldata proof
    ) public {
        ZetherPoolStore.Layout storage l = ZetherPoolStore.$();
        bool on = l.auditorLink;
        bytes32 digest =
            ZetherPoolLib._withdrawHiddenCtxDigest(ZetherPoolLib._tailWord(), w, credit, delivery, link, on);
        _withdrawHiddenVerify(l, w, credit.cCpW, link, ZetherPoolLib._ctx(digest), proof);
        ZetherPoolLib.Bases memory b;
        if (on) {
            b = ZetherPoolLib._keyBases(ZetherPoolLib._set(), ZetherPoolLib._withdrawId(true), 0);
            _linkSigma(digest, b, link);
        }
        IZetherToken.G1 memory yRcpt = _creditLinks(digest, on, w.recipient, credit, sigma, proof);
        if (on) _linkKeep(l, w.nullifier, digest, b, link, proof);
        _withdrawHiddenEffects(l, w, credit, delivery, yRcpt);
    }

    /// The credit's Σ (ZAP-0065) under `Y_rcpt = keyOf(recipient)`, the token's auditor key (`O` without one) and
    /// `auditorEpoch`, then the opening PoK of `cCpW` (role 2); the bases of the key's first committed column (the last
    /// but one with the auditor link). Returns `Y_rcpt`.
    function _creditLinks(
        bytes32 digest,
        bool on,
        bytes32 recipient,
        ZetherPoolTypes.ZetherPoolCredit calldata credit,
        ZetherPoolTypes.ZetherPoolCreditSigma calldata sigma,
        bytes calldata proof
    ) private view returns (IZetherToken.G1 memory yRcpt) {
        ZetherPoolLib.Bases memory b = ZetherPoolLib._keyBases(
            ZetherPoolLib._set(), ZetherPoolLib._withdrawId(true), on ? 1 : 0
        );
        ZetherPoolLib.CreditLinkStmt memory st = _creditStmt(recipient);
        ZetherPoolLib.Dom memory d = ZetherPoolLib._dom();
        ZetherPoolTypes.ZetherPoolCredit memory c = credit;
        ZetherPoolTypes.ZetherPoolCreditSigma memory s = sigma;
        ZetherPoolLib._verifyCreditSigma(d, digest, st, b, c, s);
        ZetherPoolLib._verifyOpeningPok(d, digest, 2, keccak256(proof), b, c.cCpW, s.pok);
        yRcpt = st.yRcpt;
    }

    /// The credit's statement: `Y_rcpt = keyOf(recipient)` (the registry's, never calldata), the token's auditor key
    /// (`O` without one) and its `auditorEpoch`.
    function _creditStmt(bytes32 recipient) private view returns (ZetherPoolLib.CreditLinkStmt memory st) {
        ZetherLib.ZetherStorage storage z = ZetherLib.$();
        st.yRcpt = abi.decode(IUARegistry(ChainEnvCode.registry()).keyOf(recipient), (IZetherToken.G1));
        st.recipient = recipient;
        if (z.auditorKey.length != 0) st.yA = abi.decode(z.auditorKey, (IZetherToken.G1));
        st.keyEpoch = z.auditorEpoch;
    }

    function _withdrawHiddenVerify(
        ZetherPoolStore.Layout storage l,
        ZetherPoolTypes.ZetherPoolWithdrawHidden calldata w,
        IZetherToken.G1 calldata cCpW,
        ZetherPoolTypes.ZetherPoolAuditorLink calldata link,
        uint256 ctx,
        bytes calldata proof
    ) internal view {
        bool assoc = l.associationMode != 0;
        uint256[] memory x = new uint256[](assoc ? 8 : 7);
        (x[0], x[1], x[2], x[3], x[4], x[5], x[6]) =
        (uint256(w.root), uint256(w.nullifier), uint256(w.changeLeaf), uint256(w.wMemo), w.fee, ctx, l.poolId);
        if (assoc) x[7] = uint256(w.aspRoot);
        IZetherToken.G1[] memory c = new IZetherToken.G1[](l.auditorLink ? 2 : 1);
        c[0] = cCpW;
        if (l.auditorLink) c[1] = link.cCp;
        ZetherPoolLib._set().verify(ZetherPoolLib._withdrawId(true), x, c, proof);
    }

    /// ZAP-0063: the nullifier's record `(3, changeIndex, 0, fee)`, `withdrawMemos[nf] = wMemo`, the spend log, the change
    /// leaf (a zero change too), its delivery; the credit record `R_w` (inline under `BUNDLE`, SSTORE2 under `COMPACT`)
    /// with the token's `auditorEpoch`; `(cW, dW)` into the recipient's pending (`pendingSeq + 1`, indexed by `nf`, PFS-0007); `totalShielded`
    /// lowered by `fee` only (the credit moves no unit, ZAP-0014); `PoolWithdrawnHidden`.
    function _withdrawHiddenEffects(
        ZetherPoolStore.Layout storage l,
        ZetherPoolTypes.ZetherPoolWithdrawHidden calldata w,
        ZetherPoolTypes.ZetherPoolCredit calldata credit,
        ZetherPoolTypes.ZetherPoolDelivery calldata delivery,
        IZetherToken.G1 memory yRcpt
    ) private {
        uint32 changeIndex = uint32(l.nextIndex);
        l.nullifiers[w.nullifier] =
            ZetherPoolTypes.SPEND_WITHDRAW_HIDDEN | (uint256(changeIndex) << 8) | (uint256(w.fee) << 104);
        l.withdrawMemos[w.nullifier] = w.wMemo;
        l.spends[l.spendCount++] = w.nullifier;
        ZetherPoolLib._insert(w.changeLeaf);
        ZetherPoolLib._storeDelivery(changeIndex, delivery);
        ZetherLib.ZetherStorage storage z = ZetherLib.$();
        bytes memory rw = abi.encode(yRcpt, credit.cW, credit.dW, credit.cWa, credit.dWa);
        ZetherPoolStore.Credit storage c = l.poolCredits[w.nullifier];
        c.keyEpoch = z.auditorEpoch;
        if (z.disclosureMode == ZetherTypes.DisclosureMode.COMPACT) c.pointer = SSTORE2.write(rw);
        else c.record = rw;
        z.totalShielded -= w.fee;
        ZetherLib._creditRef(
            z, ZetherTypes.UA.wrap(w.recipient), abi.encode(credit.cW), abi.encode(credit.dW), w.nullifier
        );
        emit IZetherPool.PoolWithdrawnHidden(w.nullifier, w.recipient, w.relayer, w.fee, changeIndex);
    }

    // ------------------------------------------------------------------ the ragequit (ZAP-0022, ZAP-0023), module O
    // `ragequitChecks` and `ragequitFinish` are forwarded by the token (CTR-ZTH-0094): they read `mtxPoolRagequit`'s own
    // arguments, a prefix of them by position, and a tail word the token appends.

    /// ZAP-0022's checks before the signature, in order (no `PAUSE`, no hook): the pool on (`PoolDisabled`), the expiry
    /// (`Expired`), the label's record (`LabelUnknown`), `leafIndex < nextIndex` (`LeafUnknown`; no `TreeFull`: nothing is
    /// inserted, ZAP-0069), `nullifier < r` (`NotAField`) and not 0 (`NullifierZero`), unspent (`NullifierSpent`). Returns the recorded depositor, the
    /// statement digest (tail: the token's domain separator) and the signed digest over it and the proof's hash, which
    /// the token hands to `requireAuthorized` (the recorded depositor only).
    function ragequitChecks(
        bytes32 label,
        uint32 leafIndex,
        uint64 amount,
        bytes32 nullifier,
        uint64 validUntilBlock,
        bytes calldata proof
    ) public view returns (bytes32 depositor, bytes32 digest, bytes32 signed) {
        ZetherPoolLib._poolOpen(validUntilBlock);
        ZetherPoolStore.Layout storage l = ZetherPoolStore.$();
        depositor = l.deposits[label].depositor;
        if (l.deposits[label].source == 0) revert IZetherPool.LabelUnknown();
        if (leafIndex >= l.nextIndex) revert IZetherPool.LeafUnknown();
        if (uint256(nullifier) >= R) revert IZetherPool.NotAField();
        if (nullifier == 0) revert IZetherPool.NullifierZero();
        if (l.nullifiers[nullifier] != 0) revert IZetherPool.NullifierSpent();
        bytes32 sh;
        (sh, digest) = ZetherPoolLib._ragequitStatement(
            ZetherPoolLib.Typed(ZetherPoolLib._tailWord(), ChainEnvCode.chainUid()),
            label,
            leafIndex,
            amount,
            nullifier,
            validUntilBlock
        );
        signed = ZetherPoolLib._ragequitSigned(ZetherPoolLib._tailWord(), sh, proof);
    }

    /// ZAP-0022's proof and ZAP-0023's effects: the proof under the ragequit key with `(leaves[leafIndex], leafIndex,
    /// label, amount, nullifier, poolId, ctx)` (`BadProof`, `PrecompileMissing`), the leaf read from state; then the
    /// nullifier's record (kind 2, `(2, 0, amount, 0)` and the deposit's index, PFS-0007), the spend log, nothing inserted; the payout by the label's source:
    /// hidden `[amount]G` into the depositor's pending (indexed by the nullifier), public `totalShielded -= amount` (the token moves the units
    /// after); `PoolRagequit`. Tail: the statement digest. Returns the label's source.
    function ragequitFinish(
        bytes32 label,
        uint32 leafIndex,
        uint64 amount,
        bytes32 nullifier,
        uint64,
        bytes calldata proof
    ) public returns (uint8 source) {
        ZetherPoolStore.Layout storage l = ZetherPoolStore.$();
        uint256[] memory x = new uint256[](7);
        (x[0], x[1], x[2], x[3], x[4], x[5], x[6]) =
        (
            uint256(l.leaves[leafIndex]),
            leafIndex,
            uint256(label),
            amount,
            uint256(nullifier),
            l.poolId,
            ZetherPoolLib._ctx(ZetherPoolLib._tailWord())
        );
        IZetherPoolVerifier(ChainEnvCode.dep(ENV_ZETHER_POOL))
            .verify(ZetherPoolLib._ragequitId(), x, new IZetherToken.G1[](0), proof);
        ZetherPoolStore.Deposit storage d = l.deposits[label];
        l.nullifiers[nullifier] =
            ZetherPoolTypes.SPEND_RAGEQUIT | (uint256(amount) << 40) | (uint256(d.depositIndex) << 168);
        l.spends[l.spendCount++] = nullifier;
        source = d.source;
        ZetherLib.ZetherStorage storage z = ZetherLib.$();
        if (source == ZetherPoolTypes.SOURCE_PUBLIC) {
            z.totalShielded -= amount;
        } else {
            ZetherLib._creditRef(z, ZetherTypes.UA.wrap(d.depositor), ZetherLib._ver().g1MulBase(amount), "", nullifier);
        }
        emit IZetherPool.PoolRagequit(label, d.depositor, nullifier, amount);
    }

    /// ZAP-0020 (3) to (6), ZAP-0062 (3) to (6), in order: `nullifier`, `changeLeaf` and `word` (the hidden withdraw's
    /// `wMemo`, else 0) below `r` (`NotAField`); a free slot for the change (`TreeFull`, ZAP-0069); `root` in the window
    /// (`UnknownRoot`); `aspRoot` zero under `ALL` (`AspRootForbidden`), else in the association window (`CHAIN_DERIVED`)
    /// or the ASP's (`NAMED_ASP`) (`UnknownAspRoot`); `nullifier` unspent (`NullifierSpent`); a delivery only under
    /// `CREATOR` (`DeliveryForbidden`), well formed (ZAP-0055); the auditor link present exactly when the token's
    /// `auditorLink` is on (absent: the all-zero form; `AuditorLinkRequired`, `AuditorLinkForbidden`). Every read before
    /// the verify, so a stale proof costs no pairing.
    function _spendChecks(
        bytes32 nullifier,
        bytes32 changeLeaf,
        bytes32 word,
        bytes32 root,
        bytes32 aspRoot,
        ZetherPoolTypes.ZetherPoolDelivery calldata delivery,
        ZetherPoolTypes.ZetherPoolAuditorLink calldata link
    ) internal view {
        if (uint256(nullifier) >= R || uint256(changeLeaf) >= R || uint256(word) >= R) revert IZetherPool.NotAField();
        if (nullifier == 0) revert IZetherPool.NullifierZero(); // PFS-0007
        ZetherPoolStore.Layout storage l = ZetherPoolStore.$();
        if (l.nextIndex >> ZetherPoolLib.DEPTH != 0) revert IZetherPool.TreeFull();
        if (!ZetherPoolLib._rootKnown(root)) revert IZetherPool.UnknownRoot();
        _checkAspRoot(l, aspRoot);
        if (l.nullifiers[nullifier] != 0) revert IZetherPool.NullifierSpent();
        bool creator = l.ragequitMode == ZetherPoolLib.RAGEQUIT_CREATOR;
        if (!creator && !ZetherPoolLib._deliveryEmpty(delivery)) revert IZetherPool.DeliveryForbidden();
        ZetherPoolLib._checkDelivery(delivery, creator);
        _checkLinkShape(l, link);
    }

    function _checkAspRoot(ZetherPoolStore.Layout storage l, bytes32 aspRoot) private view {
        uint8 m = l.associationMode;
        if (m == 0) {
            if (aspRoot != 0) revert IZetherPool.AspRootForbidden();
        } else if (m == ZetherPoolLib.CHAIN_DERIVED
                ? !ZetherPoolLib._inWindow(l.assocRoots, l.assocWindow, aspRoot)
                : !ZetherPoolLib._inWindow(l.aspRoots, l.aspSeq, aspRoot)) {
            revert IZetherPool.UnknownAspRoot();
        }
    }

    /// ZAP-0020 (6): the link present exactly when the token's `auditorLink` is on.
    function _checkLinkShape(ZetherPoolStore.Layout storage l, ZetherPoolTypes.ZetherPoolAuditorLink calldata link)
        private
        view
    {
        bool on = l.auditorLink;
        if (_linkEmpty(link) == on) {
            if (on) revert IZetherPool.AuditorLinkRequired();
            revert IZetherPool.AuditorLinkForbidden();
        }
    }

    /// ZAP-0020 (8), ZAP-0062 (9), ZAP-0040: the link's Σ under the token's current auditor key and epoch, `b` the bases
    /// of the key's last committed column.
    function _linkSigma(
        bytes32 digest,
        ZetherPoolLib.Bases memory b,
        ZetherPoolTypes.ZetherPoolAuditorLink calldata link
    ) internal view {
        ZetherLib.ZetherStorage storage z = ZetherLib.$();
        uint32 epoch = z.auditorEpoch;
        ZetherPoolLib.Dom memory d = ZetherPoolLib._dom();
        ZetherPoolTypes.ZetherPoolAuditorLink memory m = link;
        ZetherPoolLib._verifyAuditorLink(d, digest, abi.decode(z.auditorKey, (IZetherToken.G1)), epoch, b, m);
    }

    /// ZAP-0067, ZAP-0013: the opening PoK of `link.cCp` (role 3) over the proof's hash; the record `C_a ‖ D_a ‖ C_cp`
    /// (384 B) by SSTORE2 with the token's `auditorEpoch`.
    function _linkKeep(
        ZetherPoolStore.Layout storage l,
        bytes32 nf,
        bytes32 digest,
        ZetherPoolLib.Bases memory b,
        ZetherPoolTypes.ZetherPoolAuditorLink calldata link,
        bytes calldata proof
    ) internal {
        ZetherPoolLib.Dom memory d = ZetherPoolLib._dom();
        ZetherPoolTypes.ZetherPoolAuditorLink memory m = link;
        uint32 epoch = ZetherLib.$().auditorEpoch;
        ZetherPoolLib._verifyOpeningPok(d, digest, 3, keccak256(proof), b, m.cCp, m.pok);
        l.auditorLinks[nf] = ZetherPoolStore.AuditorLink(SSTORE2.write(abi.encode(m.cA, m.dA, m.cCp)), epoch);
    }

    /// ZAP-0020 (6): the absent link is its one canonical form, every one of its 35 static words zero.
    function _linkEmpty(ZetherPoolTypes.ZetherPoolAuditorLink calldata link) private pure returns (bool e) {
        assembly ("memory-safe") {
            let acc := 0
            for { let i := 0 } lt(i, 35) { i := add(i, 1) } { acc := or(acc, calldataload(add(link, mul(i, 32)))) }
            e := iszero(acc)
        }
    }

    function _withdrawVerify(
        ZetherPoolStore.Layout storage l,
        ZetherPoolTypes.ZetherPoolWithdraw calldata w,
        ZetherPoolTypes.ZetherPoolAuditorLink calldata link,
        uint256 ctx,
        bytes calldata proof
    ) private view {
        bool assoc = l.associationMode != 0;
        uint256[] memory x = new uint256[](assoc ? 8 : 7);
        (x[0], x[1], x[2], x[3], x[4], x[5], x[6]) =
        (uint256(w.root), uint256(w.nullifier), uint256(w.changeLeaf), w.amount, w.fee, ctx, l.poolId);
        if (assoc) x[7] = uint256(w.aspRoot);
        IZetherToken.G1[] memory c = new IZetherToken.G1[](l.auditorLink ? 1 : 0);
        if (l.auditorLink) c[0] = link.cCp;
        ZetherPoolLib._set().verify(ZetherPoolLib._withdrawId(false), x, c, proof);
    }

    function _withdrawEffects(
        ZetherPoolStore.Layout storage l,
        ZetherPoolTypes.ZetherPoolWithdraw calldata w,
        ZetherPoolTypes.ZetherPoolDelivery calldata delivery
    ) private {
        uint32 changeIndex = uint32(l.nextIndex);
        l.nullifiers[w.nullifier] = ZetherPoolTypes.SPEND_WITHDRAW | (uint256(changeIndex) << 8)
            | (uint256(w.amount) << 40) | (uint256(w.fee) << 104);
        l.spends[l.spendCount++] = w.nullifier;
        ZetherPoolLib._insert(w.changeLeaf);
        ZetherPoolLib._storeDelivery(changeIndex, delivery);
        ZetherLib.ZetherStorage storage z = ZetherLib.$();
        if (w.leg == ZetherPoolTypes.LEG_PUBLIC) {
            z.totalShielded -= uint256(w.amount) + w.fee;
        } else {
            z.totalShielded -= w.fee;
            ZetherLib._creditRef(
                z, ZetherTypes.UA.wrap(w.recipient), ZetherLib._ver().g1MulBase(w.amount), "", w.nullifier
            );
        }
        emit IZetherPool.PoolWithdrawn(w.nullifier, w.leg, w.recipient, w.amount, w.relayer, w.fee, changeIndex);
    }
}
