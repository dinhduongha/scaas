// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {MessageHashUtils} from "@openzeppelin/contracts/utils/cryptography/MessageHashUtils.sol";
import {IZetherToken} from "../IZetherToken.sol";
import {G1Bls12381} from "../ZetherCurves.sol";
import {ZetherTranscript as T} from "../ZetherTranscript.sol";
import {ZetherTypes} from "../ZetherTypes.sol";
import {IZetherPool} from "./IZetherPool.sol";
import {ZetherPoolLib} from "./ZetherPoolLib.sol";
import {ZetherPoolSecondAuditorTypes as S} from "./ZetherPoolSecondAuditorTypes.sol";

/// @title The credit's link of the pool's hidden withdraw with a second auditor C (spec 2026-12-27-second-auditor SAU-0013,
///        SAU-0033): ZAP-0065's with `cWa2`, `a6` and one line more. Not pinned: no registry entry, one release's bytecode.
/// @notice **UNAUDITED.** Stateless: no storage, no `this`, no `msg.sender`. The withdraw's proof, its auditor link and the
///         opening proof of `cCpW` are the built verifiers' (`_verifyOpeningPok` over this digest).
library ZetherPoolSecondAuditorVerifier {
    uint256 private constant R = G1Bls12381.R;

    bytes32 internal constant TH_WITHDRAW_HIDDEN = keccak256(
        "ZetherPoolWithdrawHiddenSecondAuditor(bytes32 chainUid,bytes32 root,bytes32 aspRoot,bytes32 nullifier,bytes32 changeLeaf,bytes32 recipient,bytes32 wMemo,bytes32 relayer,uint64 fee,uint64 validUntilBlock,bytes32 secondAuditorUA,bytes32 payId)"
    );
    bytes32 internal constant TH_WITHDRAW_HIDDEN_CTX = keccak256(
        "ZetherPoolWithdrawHiddenSecondAuditorCtx(ZetherPoolWithdrawHiddenSecondAuditor w,bytes32 creditHash,bytes32 deliveryHash,bytes32 auditorLinkHash)"
        "ZetherPoolWithdrawHiddenSecondAuditor(bytes32 chainUid,bytes32 root,bytes32 aspRoot,bytes32 nullifier,bytes32 changeLeaf,bytes32 recipient,bytes32 wMemo,bytes32 relayer,uint64 fee,uint64 validUntilBlock,bytes32 secondAuditorUA,bytes32 payId)"
    );

    /// @notice Checks the credit by its points (`BadCredit`: `dW`, `cCpW`, `dWa` or `cWa2` is `O`), then its link
    ///         (`BadCreditSigma`): `zS·G == a1 + e·dW`, `zW·G + zS·Y_rcpt == a2 + e·cW`, `zT·G == a3 + e·dWa`, with the state's
    ///         copy `zW·G + zT·Y_a == a4 + e·cWa`, `zW·B_1 + zR0·B_2 + zR1·B_3 == a5 + e·cCpW`, `zW·G + zT·Y_c == a6 + e·cWa2`.
    /// @dev `dWa` stands without the state's copy too, and `zT·G == a3 + e·dWa` with it: that line alone holds `dWa` to the
    ///      `t_w` of C's copy. The entry keeps for itself: `Y_rcpt` is not `O` and is its UA's key, `Y_a` is not the payee's.
    /// @param stmt The withdraw's digest, unreduced (`withdrawHiddenDigest`).
    function verifyCredit(
        ZetherPoolLib.Dom memory d,
        bytes32 stmt,
        S.CreditStatementSecondAuditor memory w,
        ZetherPoolLib.Bases memory b,
        S.ZetherPoolCreditSecondAuditor memory c,
        S.ZetherPoolCreditSigmaSecondAuditor memory s
    ) external view {
        if (_o(c.dW) || _o(c.cCpW) || _o(c.dWa) || _o(c.cWa2)) {
            revert IZetherPool.BadCredit();
        }
        if (!_shape(w, c, s) || !_link(d, stmt, w, b, c, s)) revert IZetherPool.BadCreditSigma();
    }

    /// @dev No other point `O`; `cWa` and `a4` there exactly with the state's auditor; `Y_c` a key, its UA's, and neither the
    ///      payee's nor the state's auditor's (SAU-0011); every scalar `< r`.
    function _shape(
        S.CreditStatementSecondAuditor memory w,
        S.ZetherPoolCreditSecondAuditor memory c,
        S.ZetherPoolCreditSigmaSecondAuditor memory s
    ) private pure returns (bool) {
        if (_o(c.cW) || _o(s.a1) || _o(s.a2) || _o(s.a3) || _o(s.a5) || _o(s.a6)) return false;
        bool alone = _o(w.yA);
        if (_o(c.cWa) != alone || _o(s.a4) != alone) return false;
        bytes memory yC = abi.encode(w.yC);
        bytes32 h = keccak256(yC);
        if (_o(w.yC) || h == keccak256(abi.encode(w.yRcpt)) || h == keccak256(abi.encode(w.yA))) return false;
        if (ZetherTypes.UA.unwrap(ZetherTypes.toUA(yC)) != w.secondAuditorUA) return false;
        return s.zW < R && s.zS < R && s.zT < R && s.zR0 < R && s.zR1 < R;
    }

    function _link(
        ZetherPoolLib.Dom memory d,
        bytes32 stmt,
        S.CreditStatementSecondAuditor memory w,
        ZetherPoolLib.Bases memory b,
        S.ZetherPoolCreditSecondAuditor memory c,
        S.ZetherPoolCreditSigmaSecondAuditor memory s
    ) private view returns (bool) {
        (, uint256 e) = T.challenge(_state(d, stmt, w, b, c, s), "e", R);
        if (e == 0) return false;
        uint256 ne = R - e;
        IZetherToken.G1 memory g = abi.decode(G1Bls12381.generator(), (IZetherToken.G1));
        return _zero(abi.encode(g, s.zS, s.a1, R - 1, c.dW, ne))
            && _zero(abi.encode(g, s.zW, w.yRcpt, s.zS, s.a2, R - 1, c.cW, ne))
            && _zero(abi.encode(g, s.zT, s.a3, R - 1, c.dWa, ne))
            && (_o(w.yA) || _zero(abi.encode(g, s.zW, w.yA, s.zT, s.a4, R - 1, c.cWa, ne)))
            && _zero(abi.encode(b.b1, s.zW, b.b2, s.zR0, b.b3, s.zR1, s.a5, R - 1, c.cCpW, ne))
            && _zero(abi.encode(g, s.zW, w.yC, s.zT, s.a6, R - 1, c.cWa2, ne));
    }

    /// @dev The transcript before `e` (SAU-0013): `Y_a` is `O` without the state's copy.
    function _state(
        ZetherPoolLib.Dom memory d,
        bytes32 stmt,
        S.CreditStatementSecondAuditor memory w,
        ZetherPoolLib.Bases memory b,
        S.ZetherPoolCreditSecondAuditor memory c,
        S.ZetherPoolCreditSigmaSecondAuditor memory s
    ) internal pure returns (bytes32 st) {
        st = T.absorb(keccak256("SCAAS-ZETHER-POOL-CREDIT-AUD2-V1"), "chainUid", abi.encode(d.chainUid));
        st = T.absorb(st, "chainid", abi.encode(d.chainId));
        st = T.absorb(st, "token", abi.encodePacked(d.token));
        st = T.absorb(st, "stmt", abi.encode(stmt));
        st = T.absorb(st, "G", G1Bls12381.generator());
        st = _pt(st, "Y_rcpt", w.yRcpt);
        st = T.absorb(st, "recipient", abi.encode(w.recipient));
        st = _pt(st, "Y_a", w.yA);
        st = T.absorb(st, "keyEpoch", abi.encodePacked(w.keyEpoch));
        st = _pt(st, "Y_c", w.yC);
        st = T.absorb(st, "secondAuditorUA", abi.encode(w.secondAuditorUA));
        st = _pt(st, "B1", b.b1);
        st = _pt(st, "B2", b.b2);
        st = _pt(st, "B3", b.b3);
        st = _pt(st, "cW", c.cW);
        st = _pt(st, "dW", c.dW);
        st = _pt(st, "cWa", c.cWa);
        st = _pt(st, "dWa", c.dWa);
        st = _pt(st, "cWa2", c.cWa2);
        st = _pt(st, "cCpW", c.cCpW);
        st = _pt(st, "a1", s.a1);
        st = _pt(st, "a2", s.a2);
        st = _pt(st, "a3", s.a3);
        st = _pt(st, "a4", s.a4);
        st = _pt(st, "a5", s.a5);
        st = _pt(st, "a6", s.a6);
    }

    /// @notice SAU-0033: the statement digest under the token's domain `separator`; the circuit takes it mod `r`, the links and
    ///         the opening proofs whole.
    function withdrawHiddenDigest(
        bytes32 separator,
        S.ZetherPoolWithdrawHiddenSecondAuditor memory w,
        S.ZetherPoolCreditSecondAuditor memory credit,
        bytes32 deliveryHash,
        bytes32 auditorLinkHash
    ) internal pure returns (bytes32) {
        return MessageHashUtils.toTypedDataHash(
            separator,
            keccak256(
                abi.encode(
                    TH_WITHDRAW_HIDDEN_CTX,
                    keccak256(abi.encode(TH_WITHDRAW_HIDDEN, w)),
                    keccak256(abi.encode(credit)),
                    deliveryHash,
                    auditorLinkHash
                )
            )
        );
    }

    /// @dev `terms` is EIP-2537's G1MSM input, 160 B a term: true iff the sum is `O`. A point the precompile refuses (the
    ///      subgroup included), or a chain without it, is false.
    function _zero(bytes memory terms) private view returns (bool zero) {
        assembly ("memory-safe") {
            let out := mload(0x40)
            let ok := staticcall(gas(), 0x0c, add(terms, 32), mload(terms), out, 128)
            zero := and(
                and(ok, eq(returndatasize(), 128)),
                iszero(or(or(mload(out), mload(add(out, 32))), or(mload(add(out, 64)), mload(add(out, 96)))))
            )
        }
    }

    function _pt(bytes32 st, string memory label, IZetherToken.G1 memory p) private pure returns (bytes32) {
        return T.absorb(st, label, abi.encode(p));
    }

    function _o(IZetherToken.G1 memory p) private pure returns (bool) {
        return ZetherPoolLib._isO(p);
    }
}
