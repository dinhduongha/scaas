// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {IMetaTx} from "../metatx/IMetaTx.sol";
import {IZetherToken} from "./IZetherToken.sol";
import {IUALedger} from "../metatx/IUALedger.sol";
import {ZetherTypes} from "./ZetherTypes.sol";
import {ZetherLib} from "./ZetherLib.sol";
import {IConfidentialToken} from "../confidential/IConfidentialToken.sol";

/// @title The prover views of every Zether token (CTR-ZTH-0046): the statement a token will build at this block.
/// @notice **UNAUDITED.** Stateless, no admin, no upgrade, one instance for every token on
///         every curve (as `ZetherDisclosure`). It reads the token's views (`verifier`, `registry`, `chainUid`,
///         `confidentialFee`, `minDecoyFee`, `maxDecryptableShielded`, `auditorKey`, `auditorMode`, `disclosureMode`, `accountState`)
///         and runs the token's own builders (`ZetherLib`, internal), so the bytes are the token's, with the same cheap
///         checks. The caller picks the token it trusts. `envelopeBinding` 0 = a direct call (`ZTX_V1_DIRECT`), else the envelope's binding
///         (`ZTX_V1_RELAYED`, `IZetherToken.envelopeBinding`). A transfer's `auditorUA` and `auditorCheck` are the call's own; with
///         the auditor on, a direct call's binding word is their digest (ABS-0011).
contract ZetherStatements {
    /// @notice The multi-recipient statement by its stored form `mode`: BUNDLE (`mtxConfidentialTransfer` on a `BUNDLE` token), HASH
    ///         (`mtxConfidentialTransferCompact`, and `mtxConfidentialTransfer` on a `COMPACT` token; `sealedMemo` given).
    ///         `TransferEntryDisabled` for a form other than HASH on a `COMPACT` token, the
    ///         auditor errors by `auditorMode`.
    function transferStatement(
        address token,
        IZetherToken.ZetherMulti calldata t,
        ZetherTypes.TransferMode mode,
        bytes32 auditorUA,
        uint8 auditorCheck,
        bytes32 envelopeBinding
    ) external view returns (bytes memory) {
        ZetherLib.Ctx memory c = _named(token, auditorUA, envelopeBinding);
        ZetherLib.Acct memory a = _acct(token, ZetherLib.multiFrom(t));
        return ZetherLib.prepareMulti(c, a, t, mode, auditorUA, auditorCheck).statement;
    }

    /// @notice The pool deposit's transfer statement (Zether anonymity overview §2, ZAP-0015 (7)): the pool `opTag` of the
    ///         token's mode, `(ZTX_V1_DIRECT, statementDigest)` in the header, the one leg's key `sinkKey` (the token's
    ///         `H_pool`), no decoy floor.
    function poolDepositStatement(
        address token,
        IZetherToken.ZetherMulti calldata t,
        bytes calldata sinkKey,
        bytes32 statementDigest
    ) external view returns (bytes memory) {
        ZetherLib.Ctx memory c = _ctx(token, ZetherLib.TAG_DIRECT, bytes32(0)); // the leg sets the binding
        ZetherLib.Acct memory a = _acct(token, ZetherLib.multiFrom(t));
        ZetherTypes.TransferMode mode = c.disclosureMode == ZetherTypes.DisclosureMode.COMPACT
            ? ZetherTypes.TransferMode.HASH
            : ZetherTypes.TransferMode.BUNDLE;
        return ZetherLib.prepareMulti(c, a, t, mode, ZetherLib.PoolLeg(true, sinkKey, statementDigest, 0, 0)).statement;
    }

    /// @notice The single-recipient statement (`mtxConfidentialTransferSingle`).
    function transferStatementSingle(
        address token,
        IZetherToken.ZetherSingle calldata t,
        bytes32 auditorUA,
        uint8 auditorCheck,
        bytes32 envelopeBinding
    ) external view returns (bytes memory) {
        ZetherLib.Ctx memory c = _named(token, auditorUA, envelopeBinding);
        ZetherLib.Acct memory a = _acct(token, ZetherLib.uaOf(t.yFrom));
        return ZetherLib.prepareSingle(c, a, t, auditorUA, auditorCheck).statement;
    }

    /// @notice The unshield statement (`mtxUnshield`; built: `burnStatement`).
    function unshieldStatement(
        address token,
        IZetherToken.ZetherBurn calldata b,
        uint256 amount,
        bytes32 recipient,
        bytes32 envelopeBinding
    ) external view returns (bytes memory) {
        return _unshield(token, b, amount, recipient, ZetherLib.tagOf(envelopeBinding), envelopeBinding);
    }

    /// @notice The statement of `mtxUnshieldUnwrap` on an `WRAPPED_ZETHER` token: relayed, the envelope binding;
    ///         direct, `ZTX_V1_DIRECT` with the leg and `minOut` bound (`unwrapBinding`).
    function unshieldUnwrapStatement(
        address token,
        IZetherToken.ZetherBurn calldata b,
        uint256 amount,
        bytes32 recipient,
        address u,
        uint256 minOut,
        bytes32 envelopeBinding
    ) external view returns (bytes memory) {
        if (envelopeBinding != bytes32(0)) {
            return _unshield(token, b, amount, recipient, ZetherLib.TAG_RELAYED, envelopeBinding);
        }
        return _unshield(token, b, amount, recipient, ZetherLib.TAG_DIRECT, unwrapBinding(u, minOut));
    }

    /// @notice The binding word of a direct `mtxUnshieldUnwrap` (controller ruling, pending the owner).
    function unwrapBinding(address u, uint256 minOut) public pure returns (bytes32) {
        return ZetherLib.unwrapBinding(u, minOut);
    }

    function _unshield(
        address token,
        IZetherToken.ZetherBurn calldata b,
        uint256 amount,
        bytes32 recipient,
        bytes32 tag,
        bytes32 binding
    ) internal view returns (bytes memory) {
        ZetherLib.Ctx memory c = _ctx(token, tag, binding);
        ZetherLib.Acct memory a = _acct(token, ZetherLib.uaOf(b.yFrom));
        return ZetherLib.prepareUnshield(c, a, b, amount, recipient).statement;
    }

    /// @dev The context of a transfer that names `auditorUA`: `ZetherAuditorLib.select` over the token's views. The flag's
    ///      assignment check is the landing's alone.
    function _named(address token, bytes32 auditorUA, bytes32 envelopeBinding)
        internal
        view
        returns (ZetherLib.Ctx memory c)
    {
        c = _ctx(token, ZetherLib.tagOf(envelopeBinding), envelopeBinding);
        if (auditorUA == 0 || c.auditorMode == ZetherTypes.AuditorMode.NONE) return c;
        if (auditorUA == ZetherTypes.UA.unwrap(ZetherTypes.toUA(c.auditorKey))) return c;
        (bool enabled, uint64 eta, bytes memory key) = IZetherToken(token).listedAuditor(auditorUA);
        if (!enabled || block.timestamp < eta) revert IConfidentialToken.AuditorNotListed(auditorUA);
        c.auditorKey = key;
    }

    function _ctx(address token, bytes32 tag, bytes32 binding) internal view returns (ZetherLib.Ctx memory c) {
        IZetherToken t = IZetherToken(token);
        c.ver = t.verifier();
        c.registry = IUALedger(address(t)).registry();
        c.token = token;
        c.chainUid = IMetaTx(token).chainUid();
        c.psid = c.ver.proofSystemId();
        c.p = c.ver.g1EncodedBytes();
        c.fee = t.confidentialFee();
        c.minDecoyFee = t.minDecoyFee();
        c.maxShielded = t.maxDecryptableShielded();
        c.auditorKey = t.auditorKey();
        c.auditorMode = t.auditorMode();
        c.disclosureMode = t.disclosureMode();
        c.tag = tag;
        c.binding = binding;
    }

    function _acct(address token, ZetherTypes.UA from) internal view returns (ZetherLib.Acct memory) {
        IZetherToken.AccountState memory s = IZetherToken(token).accountState(from);
        return ZetherLib.Acct(s.accC, s.accD, s.accSeq, s.sendCounter);
    }
}
