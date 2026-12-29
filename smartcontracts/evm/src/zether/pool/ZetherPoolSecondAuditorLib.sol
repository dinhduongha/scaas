// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {IERC5267} from "@openzeppelin/contracts/interfaces/IERC5267.sol";
import {SSTORE2} from "../../common/SSTORE2.sol";
import {ChainEnvCode} from "../../factory/ChainEnvCode.sol";
import {IOpenFactory} from "../../factory/IOpenFactory.sol";
import {IAdmin} from "../../governance/IAdmin.sol";
import {IUARegistry} from "../../ua/IUARegistry.sol";
import {IZetherToken} from "../IZetherToken.sol";
import {IZetherSecondAuditor} from "../IZetherSecondAuditor.sol";
import {ZetherLib} from "../ZetherLib.sol";
import {ZetherSecondAuditorLib as A2} from "../ZetherSecondAuditorLib.sol";
import {ZetherTypes} from "../ZetherTypes.sol";
import {IZetherPool} from "./IZetherPool.sol";
import {ZetherPoolLib} from "./ZetherPoolLib.sol";
import {ZetherPoolSecondAuditorTypes as S} from "./ZetherPoolSecondAuditorTypes.sol";
import {ZetherPoolSecondAuditorVerifier as V} from "./ZetherPoolSecondAuditorVerifier.sol";
import {ZetherPoolSpendLib} from "./ZetherPoolSpendLib.sol";
import {ZetherPoolStore} from "./ZetherPoolStore.sol";
import {ZetherPoolTypes} from "./ZetherPoolTypes.sol";

/// @title The pool's hidden withdraw with a second auditor C (spec 2026-12-27-second-auditor.md): its checks, statement, finish and
///        stored form, the readers.
/// @notice **UNAUDITED.** Linked external library over the token's `scaas.zether.pool`, reached by `DELEGATECALL`.
library ZetherPoolSecondAuditorLib {
    // ------------------------------------------------------------------ the entry (SAU-0004, SAU-0013, SAU-0033)
    // `withdrawHiddenChecks` and `withdrawHiddenFinish` are forwarded by the token (CTR-ZTH-0094): they read
    // `mtxPoolWithdrawHiddenSecondAuditor`'s own arguments and, the second, a tail word, the token's domain separator.

    /// @notice `ZetherPoolSpendLib.withdrawHiddenChecks` with C: the spend checks; C's key, C neither the payee nor, with the
    ///         token's auditor's copy, that auditor; with that copy the payee not the auditor either (`AuditorKeyAsParty`); the copy
    ///         by the token's `auditorMode`, read from `cWa` alone (`PoolAuditorCopy`); `dW`, `cCpW`, `dWa`, `cWa2` not `O`
    ///         (`BadCredit`).
    function withdrawHiddenChecks(
        ZetherPoolTypes.ZetherPoolWithdrawHidden calldata w,
        ZetherPoolTypes.ZetherPoolCredit calldata credit,
        IZetherSecondAuditor.ZetherPoolWithdrawHiddenSecondAuditorArgs calldata a,
        ZetherPoolTypes.ZetherPoolCreditSigma calldata,
        ZetherPoolTypes.ZetherPoolDelivery calldata delivery,
        ZetherPoolTypes.ZetherPoolAuditorLink calldata link,
        bytes calldata
    ) public view {
        _checks(w, credit, a, delivery, link);
    }

    /// @notice The call's statement digest, after the pool's common checks and `withdrawHiddenChecks`.
    function poolWithdrawHiddenSecondAuditorStatement(
        ZetherPoolTypes.ZetherPoolWithdrawHidden calldata w,
        ZetherPoolTypes.ZetherPoolCredit calldata credit,
        IZetherSecondAuditor.ZetherPoolWithdrawHiddenSecondAuditorArgs calldata a,
        ZetherPoolTypes.ZetherPoolDelivery calldata delivery,
        ZetherPoolTypes.ZetherPoolAuditorLink calldata link
    ) public view returns (bytes32 digest) {
        _open(w.chainUid, w.validUntilBlock);
        _checks(w, credit, a, delivery, link);
        return _digest(_separator(), w, credit, a, delivery, link);
    }

    /// @notice `ZetherPoolSpendLib.withdrawHiddenFinish` with C: the proof, the auditor link and the opening proofs are the built
    ///         ones over this entry's digest, the credit's link is C's (`BadCreditSigma`); then the effects.
    function withdrawHiddenFinish(
        ZetherPoolTypes.ZetherPoolWithdrawHidden calldata w,
        ZetherPoolTypes.ZetherPoolCredit calldata credit,
        IZetherSecondAuditor.ZetherPoolWithdrawHiddenSecondAuditorArgs calldata a,
        ZetherPoolTypes.ZetherPoolCreditSigma calldata sigma,
        ZetherPoolTypes.ZetherPoolDelivery calldata delivery,
        ZetherPoolTypes.ZetherPoolAuditorLink calldata link,
        bytes calldata proof
    ) public {
        bytes32 digest = _digest(ZetherPoolLib._tailWord(), w, credit, a, delivery, link);
        ZetherPoolStore.Layout storage l = ZetherPoolStore.$();
        ZetherPoolSpendLib._withdrawHiddenVerify(l, w, credit.cCpW, link, ZetherPoolLib._ctx(digest), proof);
        ZetherPoolLib.Bases memory b;
        if (l.auditorLink) {
            b = ZetherPoolLib._keyBases(ZetherPoolLib._set(), ZetherPoolLib._withdrawId(true), 0);
            ZetherPoolSpendLib._linkSigma(digest, b, link);
        }
        IZetherToken.G1 memory yRcpt = _creditLinks(digest, w.recipient, credit, a, sigma, keccak256(proof));
        if (l.auditorLink) ZetherPoolSpendLib._linkKeep(l, w.nullifier, digest, b, link, proof);
        _effects(l, w, credit, a, delivery, yRcpt);
    }

    function _checks(
        ZetherPoolTypes.ZetherPoolWithdrawHidden calldata w,
        ZetherPoolTypes.ZetherPoolCredit calldata credit,
        IZetherSecondAuditor.ZetherPoolWithdrawHiddenSecondAuditorArgs calldata a,
        ZetherPoolTypes.ZetherPoolDelivery calldata delivery,
        ZetherPoolTypes.ZetherPoolAuditorLink calldata link
    ) private view {
        ZetherPoolSpendLib._spendChecks(w.nullifier, w.changeLeaf, w.wMemo, w.root, w.aspRoot, delivery, link);
        ZetherLib.ZetherStorage storage z = ZetherLib.$();
        A2._key(z, ChainEnvCode.registry(), a.secondAuditorUA);
        A2._notParty(a.secondAuditorUA, w.recipient);
        bool copy = !ZetherPoolLib._isO(credit.cWa);
        ZetherTypes.AuditorMode m = z.auditorMode;
        if (copy && m != ZetherTypes.AuditorMode.NONE) {
            bytes32 aud = ZetherTypes.UA.unwrap(ZetherTypes.toUA(z.auditorKey));
            A2._notParty(a.secondAuditorUA, aud);
            if (w.recipient == aud) revert IZetherToken.AuditorKeyAsParty();
        }
        if (m == ZetherTypes.AuditorMode.FULL ? !copy : m == ZetherTypes.AuditorMode.NONE && copy) {
            revert IZetherPool.PoolAuditorCopy();
        }
        if (
            ZetherPoolLib._isO(credit.dW) || ZetherPoolLib._isO(credit.cCpW) || ZetherPoolLib._isO(credit.dWa)
                || ZetherPoolLib._isO(a.cWa2)
        ) revert IZetherPool.BadCredit();
    }

    /// @dev SAU-0033's digest over the twin's fields, then this entry's.
    function _digest(
        bytes32 separator,
        ZetherPoolTypes.ZetherPoolWithdrawHidden calldata w,
        ZetherPoolTypes.ZetherPoolCredit calldata credit,
        IZetherSecondAuditor.ZetherPoolWithdrawHiddenSecondAuditorArgs calldata a,
        ZetherPoolTypes.ZetherPoolDelivery calldata delivery,
        ZetherPoolTypes.ZetherPoolAuditorLink calldata link
    ) private view returns (bytes32) {
        return V.withdrawHiddenDigest(
            separator,
            abi.decode(abi.encode(w, a.secondAuditorUA, a.payId), (S.ZetherPoolWithdrawHiddenSecondAuditor)),
            _credit(credit, a),
            ZetherPoolLib._deliveryHash(delivery),
            ZetherPoolLib._auditorLinkHash(link, ZetherPoolStore.$().auditorLink)
        );
    }

    /// @dev The twin's five points, then `cWa2`: the struct's order.
    function _credit(
        ZetherPoolTypes.ZetherPoolCredit calldata credit,
        IZetherSecondAuditor.ZetherPoolWithdrawHiddenSecondAuditorArgs calldata a
    ) private pure returns (S.ZetherPoolCreditSecondAuditor memory) {
        return abi.decode(abi.encode(credit, a.cWa2), (S.ZetherPoolCreditSecondAuditor));
    }

    /// @dev The credit's link under the registry's key of the payee, the token's auditor's key exactly with its copy, C's key; then
    ///      the opening proof of `cCpW` (role 2). Returns `Y_rcpt`.
    function _creditLinks(
        bytes32 digest,
        bytes32 recipient,
        ZetherPoolTypes.ZetherPoolCredit calldata credit,
        IZetherSecondAuditor.ZetherPoolWithdrawHiddenSecondAuditorArgs calldata a,
        ZetherPoolTypes.ZetherPoolCreditSigma calldata sigma,
        bytes32 proofHash
    ) private view returns (IZetherToken.G1 memory) {
        S.CreditStatementSecondAuditor memory st = _statement(recipient, credit.cWa, a.secondAuditorUA);
        ZetherPoolLib.Bases memory b = ZetherPoolLib._keyBases(
            ZetherPoolLib._set(), ZetherPoolLib._withdrawId(true), ZetherPoolStore.$().auditorLink ? 1 : 0
        );
        _verifyCredit(digest, st, b, credit, a, sigma);
        ZetherPoolTypes.ZetherPoolOpeningPok memory pok = sigma.pok;
        ZetherPoolLib._verifyOpeningPok(ZetherPoolLib._dom(), digest, 2, proofHash, b, credit.cCpW, pok);
        return st.yRcpt;
    }

    function _statement(bytes32 recipient, IZetherToken.G1 calldata cWa, bytes32 secondAuditorUA)
        private
        view
        returns (S.CreditStatementSecondAuditor memory st)
    {
        ZetherLib.ZetherStorage storage z = ZetherLib.$();
        address registry = ChainEnvCode.registry();
        st.yRcpt = abi.decode(IUARegistry(registry).keyOf(recipient), (IZetherToken.G1));
        st.recipient = recipient;
        if (!ZetherPoolLib._isO(cWa)) st.yA = abi.decode(z.auditorKey, (IZetherToken.G1));
        st.keyEpoch = z.auditorEpoch;
        st.yC = abi.decode(A2._key(z, registry, secondAuditorUA), (IZetherToken.G1));
        st.secondAuditorUA = secondAuditorUA;
    }

    function _verifyCredit(
        bytes32 digest,
        S.CreditStatementSecondAuditor memory st,
        ZetherPoolLib.Bases memory b,
        ZetherPoolTypes.ZetherPoolCredit calldata credit,
        IZetherSecondAuditor.ZetherPoolWithdrawHiddenSecondAuditorArgs calldata a,
        ZetherPoolTypes.ZetherPoolCreditSigma calldata sigma
    ) private view {
        V.verifyCredit(ZetherPoolLib._dom(), digest, st, b, _credit(credit, a), _sigma(sigma, a));
    }

    /// @dev The twin's five commitments, `a6`, then its scalars and the opening proof: the struct's order.
    function _sigma(
        ZetherPoolTypes.ZetherPoolCreditSigma calldata s,
        IZetherSecondAuditor.ZetherPoolWithdrawHiddenSecondAuditorArgs calldata a
    ) private pure returns (S.ZetherPoolCreditSigmaSecondAuditor memory) {
        return abi.decode(
            bytes.concat(
                abi.encode(s.a1, s.a2, s.a3, s.a4, s.a5, a.a6), abi.encode(s.zW, s.zS, s.zT, s.zR0, s.zR1, s.pok)
            ),
            (S.ZetherPoolCreditSigmaSecondAuditor)
        );
    }

    /// @dev `ZetherPoolSpendLib._withdrawHiddenEffects` with nullifier kind 5, this form's credit record, C's record words and
    ///      the reference's.
    function _effects(
        ZetherPoolStore.Layout storage l,
        ZetherPoolTypes.ZetherPoolWithdrawHidden calldata w,
        ZetherPoolTypes.ZetherPoolCredit calldata credit,
        IZetherSecondAuditor.ZetherPoolWithdrawHiddenSecondAuditorArgs calldata a,
        ZetherPoolTypes.ZetherPoolDelivery calldata delivery,
        IZetherToken.G1 memory yRcpt
    ) private {
        uint32 changeIndex = uint32(l.nextIndex);
        l.nullifiers[w.nullifier] = ZetherPoolTypes.SPEND_WITHDRAW_HIDDEN_SECOND_AUDITOR | (uint256(changeIndex) << 8)
            | (uint256(w.fee) << 104);
        l.withdrawMemos[w.nullifier] = w.wMemo;
        l.spends[l.spendCount++] = w.nullifier;
        ZetherPoolLib._insert(w.changeLeaf);
        ZetherPoolLib._storeDelivery(changeIndex, delivery);
        _storeCredit(w.nullifier, yRcpt, credit, a.cWa2);
        A2._storePayId(w.nullifier, a.payId);
        A2._name(w.nullifier, a.secondAuditorUA, !ZetherPoolLib._isO(credit.cWa), true, 1, A2.FORM_POOL);
        ZetherLib.ZetherStorage storage z = ZetherLib.$();
        z.totalShielded -= w.fee;
        ZetherLib._creditRef(
            z, ZetherTypes.UA.wrap(w.recipient), abi.encode(credit.cW), abi.encode(credit.dW), w.nullifier
        );
        emit IZetherPool.PoolWithdrawnHidden(w.nullifier, w.recipient, w.relayer, w.fee, changeIndex);
    }

    /// @notice `ZetherPoolSpendLib.withdrawOpen` for a view the token forwards here whole.
    function _open(bytes32 chainUid, uint64 validUntilBlock) internal view {
        ZetherPoolLib._poolOpen(validUntilBlock);
        bytes32 u = ChainEnvCode.chainUid();
        if (chainUid != u) revert IAdmin.ChainUidMismatch(u, chainUid);
    }

    /// @notice The token's domain separator for a view the token forwards here whole: from its ERC-5267 answer.
    function _separator() internal view returns (bytes32) {
        (, string memory name, string memory version,,, bytes32 salt,) = IERC5267(address(this)).eip712Domain();
        return keccak256(
            abi.encode(
                keccak256(
                    "EIP712Domain(string name,string version,uint256 chainId,address verifyingContract,bytes32 salt)"
                ),
                keccak256(bytes(name)),
                keccak256(bytes(version)),
                block.chainid,
                address(this),
                salt
            )
        );
    }

    // ------------------------------------------------------------------ the stored form (SAU-0038)

    /// @notice SAU-0038: `R_w2 = Y_rcpt ‖ cW ‖ dW ‖ cWa ‖ dWa ‖ cWa2` (768 B) with the token's `auditorEpoch`, stored as the token's
    ///         disclosure mode stores the built credit.
    function _storeCredit(
        bytes32 nf,
        IZetherToken.G1 memory yRcpt,
        ZetherPoolTypes.ZetherPoolCredit calldata credit,
        IZetherToken.G1 calldata cWa2
    ) internal {
        ZetherLib.ZetherStorage storage z = ZetherLib.$();
        ZetherPoolStore.Credit storage c = ZetherPoolStore.$().poolCreditsSecondAuditor[nf];
        bytes memory rw = abi.encode(yRcpt, credit.cW, credit.dW, credit.cWa, credit.dWa, cWa2);
        c.keyEpoch = z.auditorEpoch;
        if (z.disclosureMode == ZetherTypes.DisclosureMode.COMPACT) c.pointer = SSTORE2.write(rw);
        else c.record = rw;
    }

    // ------------------------------------------------------------------ the readers (SAU-0038)

    function poolCreditSecondAuditor(bytes32 nf)
        public
        view
        returns (IZetherSecondAuditor.ZetherPoolCreditSecondAuditorRecord memory r)
    {
        ZetherPoolStore.Credit storage c = ZetherPoolStore.$().poolCreditsSecondAuditor[nf];
        bytes memory rw = c.pointer == address(0) ? c.record : SSTORE2.read(c.pointer);
        if (rw.length == 0) return r;
        IZetherToken.G1[6] memory p = abi.decode(rw, (IZetherToken.G1[6]));
        (r.yRcpt, r.cW, r.dW, r.cWa, r.dWa, r.cWa2) = (p[0], p[1], p[2], p[3], p[4], p[5]);
        uint32 e = c.keyEpoch;
        r.keyEpoch = e;
        ZetherLib.ZetherStorage storage z = ZetherLib.$();
        if (!ZetherPoolLib._isO(r.cWa)) r.auditorKey = e == z.auditorEpoch ? z.auditorKey : z.auditorKeys[e];
    }

    function poolCreditSecondAuditorSpends(uint32 from, uint32 n)
        public
        view
        returns (IZetherSecondAuditor.ZetherPoolCreditSecondAuditorRecord[] memory credits, uint64 spendCount)
    {
        if (n > ZetherPoolLib.MAX_PAGE) revert IOpenFactory.PageTooLarge(n);
        ZetherPoolStore.Layout storage l = ZetherPoolStore.$();
        spendCount = l.spendCount;
        uint256 m = from >= spendCount ? 0 : spendCount - from < n ? spendCount - from : n;
        credits = new IZetherSecondAuditor.ZetherPoolCreditSecondAuditorRecord[](m);
        for (uint256 i; i < m; ++i) {
            credits[i] = poolCreditSecondAuditor(l.spends[from + i]);
        }
    }
}
