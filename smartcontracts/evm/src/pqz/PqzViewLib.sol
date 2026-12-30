// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {IFactoryToken} from "../factory/IFactoryToken.sol";
import {IUARegistry} from "../ua/IUARegistry.sol";
import {ZetherTypes} from "../zether/ZetherTypes.sol";
import {IPqzToken} from "./IPqzToken.sol";
import {IConfidentialWrappedToken} from "../confidential/IConfidentialToken.sol";
import {PqzCt} from "./PqzCt.sol";
import {PqzSafety} from "./PqzSafety.sol";
import {PqzKeyVerifier} from "./PqzKeyVerifier.sol";
import {PqzCore} from "./PqzCore.sol";
import {PqzAuditorLib} from "./PqzAuditorLib.sol";
import {MetaTxLib} from "../common/MetaTxLib.sol";
import {PqzPoolStmtLib} from "./pool/PqzPoolStmtLib.sol";

/// @dev The token's `disclosureStatement` entry, for `PqzViewLib`'s self-call.
interface IPqzDisclosureStatement {
    function disclosureStatement(bytes32 entryRef, uint256 leg, uint256 amount, uint8 kind, uint64 keyVersion)
        external
        view
        returns (bytes memory);
}

/// @title statement views and disclosure (D14): one of the four `DELEGATECALL` libraries of the PQZ release (plan 5h D14), in the ERC-7201
///        namespace `scaas.pqz`; the shared steps are `internal` in `PqzCore`, compiled into each. A statement view or a disclosure check is the face's declared entry, forwarded here
///        (`entries.json`, key `lib`), so no body module holds it.
/// @notice **UNAUDITED.** `address(this)` is the token.
library PqzViewLib {
    bytes32 private constant TH_TRANSFER_ARGS = keccak256(
        "PqzTransferArgs(uint64 p,uint256 validUntilBlock,uint256 shieldIn,bytes32 fromUA,uint64 keyVersion,bytes32 toUA,bytes32 beneficiaryUA,bytes16 salt,bytes32 ownTag,bytes u,bytes vTo,bytes vFrom,bytes vAuditor,bytes uFrom,bytes sealedMemo,PqzOpening openingTo,PqzOpening openingAuditor)PqzOpening(bytes mlkemCt,bytes32 x25519Eph,bytes sealedSeed)"
    );
    bytes32 private constant TH_LEG = keccak256("PqzLeg(bytes32 ua,bytes v,bytes vAuditor)");
    bytes32 private constant TH_MULTI_ARGS = keccak256(
        "PqzMultiArgs(uint64 p,uint256 validUntilBlock,uint256 shieldIn,bytes32 fromUA,uint64 keyVersion,bytes32 beneficiaryUA,uint256 decoyFee,bytes16 salt,bytes32 ownTag,bytes[] u,PqzLeg[] legs,bytes vFrom,bytes sealedMemo)PqzLeg(bytes32 ua,bytes v,bytes vAuditor)"
    );
    bytes32 private constant TH_BURN_ARGS = keccak256(
        "PqzBurnArgs(uint64 p,uint256 validUntilBlock,uint256 shieldIn,bytes32 fromUA,uint64 keyVersion,bytes32 beneficiaryUA,bytes32 ownTag,bytes u,bytes vFrom)"
    );
    bytes32 private constant TH_UNWRAP =
        keccak256("Unwrap(address underlying,bytes32 recipient,uint256 amount,uint256 minOut)");

    // ------------------------------------------------------------------ the statement views (the face's declared forwarders)

    /// @notice The op 7 statement the token builds for `t`, after every cheap check; a `sealedMemo` reads as commit-reveal.
    ///         `binding` 0 = a direct call, else the relayed call's envelope binding; the statement's word is either folded
    ///         with the mode (W-A, D15). `T` is read from the current state (plan 5h D5).
    function transferStatement(
        IPqzToken.PqzMultiArgs calldata t,
        bytes32 auditorUA,
        uint64 auditorKeyVersion,
        uint8 auditorCheck,
        bytes32 binding
    ) external view returns (bytes memory) {
        PqzCore.Env memory e = PqzCore.viewEnv(binding);
        e.mode = _modeOf(t.sealedMemo);
        (, bytes memory buf) =
            PqzCore.prepareMulti(e, _named(auditorUA, auditorKeyVersion, auditorCheck), t, msg.data[0:0], 0);
        return PqzCore._stmtOf(buf);
    }

    /// @notice The op 1 statement of `t` (`mtxConfidentialTransferSingle*`; `binding` as above).
    function transferSingleStatement(
        IPqzToken.PqzTransferArgs calldata t,
        bytes32 auditorUA,
        uint64 auditorKeyVersion,
        uint8 auditorCheck,
        bytes32 binding
    ) external view returns (bytes memory) {
        PqzCore.Env memory e = PqzCore.viewEnv(binding);
        e.mode = _modeOf(t.sealedMemo);
        (, bytes memory buf) =
            PqzCore.prepareTransfer(e, _named(auditorUA, auditorKeyVersion, auditorCheck), t, msg.data[0:0], 0);
        return PqzCore._stmtOf(buf);
    }

    /// @notice The burn (`amount > 0`) or refresh (`amount = 0`, `recipient = 0`) statement.
    function burnStatement(IPqzToken.PqzBurnArgs calldata b, uint256 amount, bytes32 recipient, bytes32 binding)
        external
        view
        returns (bytes memory)
    {
        return _burnStatement(b, amount, recipient, binding);
    }

    /// @notice Kinds 5 and 13: the burn statement of `mtxUnshieldUnwrap`. The binding word: `unwrapBinding(u, minOut)`
    ///         direct, `keccak256(abi.encode(envelope, unwrapBinding(u, minOut)))` relayed (plan 5h D15).
    function unshieldUnwrapStatement(
        IPqzToken.PqzBurnArgs calldata b,
        IConfidentialWrappedToken.Unwrap calldata x,
        bytes32 binding
    ) external view returns (bytes memory) {
        bytes32 w = keccak256(abi.encode(PqzCore.TAG_UNWRAP, x.underlying, x.minOut));
        return _burnStatement(b, x.amount, x.recipient, binding == 0 ? w : keccak256(abi.encode(binding, w)));
    }

    function _burnStatement(IPqzToken.PqzBurnArgs calldata b, uint256 amount, bytes32 recipient, bytes32 binding)
        private
        view
        returns (bytes memory)
    {
        PqzCore.Env memory e = PqzCore.viewEnv(binding);
        (e.amount, e.recipient) = (amount, recipient);
        (, bytes memory buf) = PqzCore.prepareBurn(e, b, msg.data[0:0], 0);
        return PqzCore._stmtOf(buf);
    }

    function _modeOf(bytes calldata sealedMemo) private view returns (ZetherTypes.TransferMode) {
        return sealedMemo.length != 0 ? ZetherTypes.TransferMode.HASH : PqzCore._defaultMode();
    }

    /// @dev `PqzLayer._named`.
    function _named(bytes32 auditorUA, uint64 keyVersion, uint8 check) private pure returns (bytes32[3] memory) {
        return [auditorUA, bytes32(uint256(keyVersion)), bytes32(uint256(check))];
    }

    // ------------------------------------------------------------------ EIP-712 hashes of the explicit parameters (TS-D17)

    function hashTransfer(IPqzToken.PqzTransferArgs calldata t) public pure returns (bytes32) {
        return keccak256(
            bytes.concat(
                abi.encode(
                    TH_TRANSFER_ARGS,
                    t.p,
                    t.validUntilBlock,
                    t.shieldIn,
                    t.fromUA,
                    t.keyVersion,
                    t.toUA,
                    t.beneficiaryUA,
                    t.salt,
                    t.ownTag
                ),
                abi.encode(
                    keccak256(t.u),
                    keccak256(t.vTo),
                    keccak256(t.vFrom),
                    keccak256(t.vAuditor),
                    keccak256(t.uFrom),
                    keccak256(t.sealedMemo),
                    _hashOpening(t.openingTo),
                    _hashOpening(t.openingAuditor)
                )
            )
        );
    }

    bytes32 private constant TH_OPENING = keccak256("PqzOpening(bytes mlkemCt,bytes32 x25519Eph,bytes sealedSeed)");

    function _hashOpening(IPqzToken.PqzOpening calldata x) private pure returns (bytes32) {
        return keccak256(abi.encode(TH_OPENING, keccak256(x.mlkemCt), x.x25519Eph, keccak256(x.sealedSeed)));
    }

    function _hashMulti(IPqzToken.PqzMultiArgs calldata t) private pure returns (bytes32) {
        return keccak256(
            bytes.concat(
                abi.encode(
                    TH_MULTI_ARGS,
                    t.p,
                    t.validUntilBlock,
                    t.shieldIn,
                    t.fromUA,
                    t.keyVersion,
                    t.beneficiaryUA,
                    t.decoyFee,
                    t.salt,
                    t.ownTag
                ),
                abi.encode(_hashParts(t.u), _hashLegs(t.legs), keccak256(t.vFrom), keccak256(t.sealedMemo))
            )
        );
    }

    /// @dev Raw: called with the calldata of the enveloped entry of the same parameters (`PqzLayer._libAnswer`), so the module encodes
    ///      nothing for it. What the outer struct holds of the op's own members, in its order.
    function singleWords(
        MetaTxLib.UAEnvelope calldata,
        IPqzToken.PqzTransferArgs calldata t,
        bytes32 auditorUA,
        uint64 auditorKeyVersion,
        uint8 auditorCheck,
        bytes calldata proof,
        IUARegistry.UASig calldata,
        bytes calldata accHint
    ) public pure returns (bytes32[6] memory) {
        return [
            hashTransfer(t),
            auditorUA,
            bytes32(uint256(auditorKeyVersion)),
            bytes32(uint256(auditorCheck)),
            keccak256(proof),
            keccak256(accHint)
        ];
    }

    function multiWords(
        MetaTxLib.UAEnvelope calldata,
        IPqzToken.PqzMultiArgs calldata t,
        bytes32 auditorUA,
        uint64 auditorKeyVersion,
        uint8 auditorCheck,
        bytes calldata proof,
        IUARegistry.UASig calldata,
        bytes calldata accHint
    ) public pure returns (bytes32[6] memory) {
        return [
            _hashMulti(t),
            auditorUA,
            bytes32(uint256(auditorKeyVersion)),
            bytes32(uint256(auditorCheck)),
            keccak256(proof),
            keccak256(accHint)
        ];
    }

    function burnWords(
        MetaTxLib.UAEnvelope calldata,
        IPqzToken.PqzBurnArgs calldata b,
        IPqzToken.Payout calldata p,
        bytes calldata proof,
        IUARegistry.UASig calldata,
        bytes calldata accHint
    ) public pure returns (bytes32[5] memory) {
        return [_hashBurn(b), bytes32(p.amount), p.recipient, keccak256(proof), keccak256(accHint)];
    }

    function unwrapWords(
        MetaTxLib.UAEnvelope calldata,
        IPqzToken.PqzBurnArgs calldata b,
        IConfidentialWrappedToken.Unwrap calldata x,
        bytes calldata proof,
        IUARegistry.UASig calldata,
        bytes calldata accHint
    ) public pure returns (bytes32[4] memory) {
        return [_hashBurn(b), keccak256(abi.encode(TH_UNWRAP, x)), keccak256(proof), keccak256(accHint)];
    }

    function _hashBurn(IPqzToken.PqzBurnArgs calldata b) private pure returns (bytes32) {
        return keccak256(
            abi.encode(
                TH_BURN_ARGS,
                b.p,
                b.validUntilBlock,
                b.shieldIn,
                b.fromUA,
                b.keyVersion,
                b.beneficiaryUA,
                b.ownTag,
                keccak256(b.u),
                keccak256(b.vFrom)
            )
        );
    }

    function _hashParts(bytes[] calldata u) private pure returns (bytes32) {
        bytes32[] memory h = new bytes32[](u.length);
        for (uint256 g; g < u.length; ++g) {
            h[g] = keccak256(u[g]);
        }
        return keccak256(abi.encodePacked(h));
    }

    function _hashLegs(IPqzToken.PqzLeg[] calldata legs) private pure returns (bytes32) {
        bytes32[] memory h = new bytes32[](legs.length);
        for (uint256 j; j < legs.length; ++j) {
            h[j] = keccak256(abi.encode(TH_LEG, legs[j].ua, keccak256(legs[j].v), keccak256(legs[j].vAuditor)));
        }
        return keccak256(abi.encodePacked(h));
    }

    // ------------------------------------------------------------------ the disclosure (§7.9; the face's declared forwarders)

    /// @notice The disclosure statement (§7.9) of leg `leg` of `entryRef` for `kind` (0 `SENDER_S`, 1 `RECEIVER_X`,
    ///         2 `AUDITOR`); a single-recipient entry is leg 0. `R` is read from the entry's op blob (D11). Group 3g (KV-11):
    ///         `keyVersion` selects the registered key the opening is checked against (the leg owner's, the auditor's for
    ///         `AUDITOR`); a version not stored: `KeyVersionUnknown`. It does not attest which version the leg was for.
    function disclosureStatement(bytes32 entryRef, uint256 leg, uint256 amount, uint8 kind, uint64 keyVersion)
        external
        view
        returns (bytes memory)
    {
        return PqzCore._stmtOf(PqzCore.disclosureBuffer(entryRef, leg, amount, kind, keyVersion, PqzCore.viewEnv(0), 0));
    }

    /// @notice CTR-PQZ-0014 / -0026: the precompile's verdict on `proof` for `amount` in leg `leg` of `entryRef` (`R` from
    ///         the op blob, D11). A view; no attestation. An empty proof, an unknown entry, no leg `leg`, `kind > 2`
    ///         and `amount ≥ 2^64` are false; a precompile call that fails (out of gas) reverts (C2-6).
    function verifyTransferAmount(
        bytes32 entryRef,
        uint256 leg,
        uint256 amount,
        uint8 kind,
        uint64 keyVersion,
        bytes calldata proof
    ) external view returns (bool) {
        // group 3f (spec §5.4): an `OFFCHAIN` token cannot verify without a verdict; `false` would read "the wrong amount"
        if (PqzCore.$().pqzVerifyMode != PqzCore.PRECOMPILE) revert IPqzToken.PqzVerdictRequired();
        return _verifyAmount(entryRef, leg, amount, kind, keyVersion, proof);
    }

    /// @notice Group 3f (spec §5.4): `verifyTransferAmount` with the verifier's verdict. `PRECOMPILE`: the verdict ignored, the
    ///         precompile's answer as above. `OFFCHAIN`: true iff the verdict passes spec §5.3 against `disclosureStatement`
    ///         and `proof`; false on a mismatch, a refused signature, a revoked or changed verifier, and on the statement's
    ///         shape errors as above; a starved signature check reverts `UAVerifyGas`. A view: nothing recorded
    ///         (CTR-PQZ-0014). The stronger check runs off chain: `pqz-ffi`'s verifier on `disclosureStatement` and `proof`.
    function verifyTransferAmountWithVerdict(
        bytes32 entryRef,
        uint256 leg,
        uint256 amount,
        uint8 kind,
        uint64 keyVersion,
        bytes calldata proof,
        IPqzToken.PqzSignedVerdict calldata pqzVerdict
    ) external view returns (bool) {
        PqzCore.PqzStorage storage s = PqzCore.$();
        if (s.pqzVerifyMode == PqzCore.PRECOMPILE) {
            return _verifyAmount(entryRef, leg, amount, kind, keyVersion, proof);
        }
        bytes memory st = proof.length == 0 ? bytes("") : _discStatement(entryRef, leg, amount, kind, keyVersion);
        if (st.length == 0) return false;
        PqzCore.Env memory e = PqzCore.viewEnv(0);
        return PqzPoolStmtLib.verdictStatus(
            keccak256(st), keccak256(proof), pqzVerdict, s.psid, e.registry, PqzAuditorLib._domain(e.chainUid)
        ) == 0;
    }

    /// @dev The precompile's answer (C2-6: only the statement's shape errors read false).
    function _verifyAmount(
        bytes32 entryRef,
        uint256 leg,
        uint256 amount,
        uint8 kind,
        uint64 keyVersion,
        bytes calldata proof
    ) private view returns (bool) {
        // C2-6: only the statement's shape errors (custom errors) read false; an empty revert (out of gas in the
        // sub-call) is propagated, and a failed precompile call reverts in `verdict`. KV-11: an unknown version reverts.
        if (proof.length == 0 || _discStatement(entryRef, leg, amount, kind, keyVersion).length == 0) return false;
        bytes memory buf =
            PqzCore.disclosureBuffer(entryRef, leg, amount, kind, keyVersion, PqzCore.viewEnv(0), proof.length);
        uint256 off = PqzCore.DISCLOSE;
        assembly ("memory-safe") { calldatacopy(add(add(buf, 37), off), proof.offset, proof.length) }
        return PqzCore.verdict(PqzCore.$().pqz, buf);
    }

    /// @dev `disclosureStatement`, empty on its shape errors (custom errors); an empty revert and `KeyVersionUnknown`
    ///      propagate, as the precompile form's.
    function _discStatement(bytes32 entryRef, uint256 leg, uint256 amount, uint8 kind, uint64 keyVersion)
        private
        view
        returns (bytes memory st)
    {
        try IPqzDisclosureStatement(address(this))
            .disclosureStatement(entryRef, leg, amount, kind, keyVersion) returns (
            bytes memory r
        ) {
            st = r;
        } catch (bytes memory err) {
            if (
                err.length == 0 || bytes4(err) == IPqzToken.KeyVersionUnknown.selector
                    || bytes4(err) == IPqzToken.OpUnsupported.selector
            ) {
                assembly ("memory-safe") {
                    revert(add(err, 32), mload(err))
                }
            }
        }
    }

    /// @notice Group 3h (PP-2, `pqzDebitRecord`): the record's two words as named fields; no record (`w0 == 0`):
    ///         `DebitRecordUnknown`. A narrow record with a predecessor has `prevCounter = counter − 1`.
    function debitRecord(bytes32 ua, uint64 counter) public view returns (IPqzToken.DebitRecordView memory r) {
        PqzCore.DebitRecord storage d = PqzCore.$().debitRec[ua][counter];
        uint256 w0 = d.w0;
        if (w0 == 0) revert IPqzToken.DebitRecordUnknown(ua, counter);
        (r.prevBlob, r.p, r.deltaP, r.proofStore) =
        (address(uint160(w0 >> 96)), uint64(w0 >> 32), uint16(w0 >> 16), uint8(w0 >> 8));
        r.hasPrev = r.prevBlob != address(0);
        r.proofHash = d.proofHash;
        if (uint8(w0) & PqzCore.WIDE != 0) {
            uint256 w1 = d.w1;
            (r.shieldIn, r.keyVersion, r.prevCounter) = (uint64(w1 >> 192), uint64(w1 >> 128), uint64(w1 >> 64));
        } else if (r.hasPrev) {
            r.prevCounter = counter - 1;
        }
    }
}
