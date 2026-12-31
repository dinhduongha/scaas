// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {IPqzToken} from "../IPqzToken.sol";
import {
    PqzPoolDigest,
    PqzPoolTyped,
    PqzPoolWithdrawHidden,
    PqzPoolWithdrawStepA,
    PqzPoolWithdrawStepB
} from "./PqzPoolTypes.sol";

/// SAU-0039: the taxed step B with a second auditor C, `ctx` only: `PqzPoolPayWithTax`'s fields without the reference, which
/// step A fixed as it fixed the payee and C, and with the version of C's key
struct PqzPoolPayWithTaxSecondAuditor {
    bytes32 chainUid;
    address token;
    PqzPoolDigest nullifier;
    bytes16 salt;
    bytes32 taxAccount;
    bytes32 feePayee; // 0 without a fee leg, as `feeKeyVersion`, `feeRateLo` and `feeFloor`
    uint64 payeeKeyVersion;
    uint64 taxKeyVersion;
    uint64 feeKeyVersion;
    uint64 secondAuditorKeyVersion;
    uint8 taxClass;
    uint32 taxRateLo;
    uint64 taxFloor;
    uint32 taxRateHi;
    uint64 taxCap;
    uint64 minAmt;
    uint32 feeRateLo;
    uint64 feeFloor;
    bytes32 openingsHash; // keccak256(abi.encode(the six openings in the output's order)), 0 without the opening
    address relayer;
    bytes32 feeRecipient; // of the record's public `feeB`
    uint64 validUntilBlock;
}

/// SAU-0039: its output, every ciphertext in PQP-0027's wire form; a field its shape does not use is empty or 0
struct PqzPoolTaxSecondAuditorOutput {
    bytes uPay;
    bytes vNet;
    bytes vTax;
    bytes vNetAuditor;
    bytes vTaxAuditor;
    bytes vNetSecondAuditor; // C reads the payee's leg alone
    bytes vFee;
    bytes vFeeAuditor;
    bytes uFee; // only where the fee leg is a randomness group of its own
    bytes uTax; // only in a split shape: the second group's, the tax leg first
    IPqzToken.PqzOpening openingPayee;
    IPqzToken.PqzOpening openingTax;
    IPqzToken.PqzOpening openingAuditor;
    IPqzToken.PqzOpening openingSecondAuditor;
    IPqzToken.PqzOpening openingFee;
    IPqzToken.PqzOpening openingFeeAuditor;
    bytes envPayee; // a token without the opening
    uint64 envPayeeKemVersion;
    bytes envTax;
    uint64 envTaxKemVersion;
    bytes sealedRef; // an opening token
}

/// @notice SAU-0033: `ctx` of the pool payouts with a second auditor C: each entry's own EIP-712 struct, the built one's fields and
///         C's after them, so a proof made for one entry fails at the other. Every digest member canonical, as `PqzPoolTyped`.
///         **UNAUDITED.**
library PqzPoolSecondAuditorTyped {
    bytes32 internal constant WITHDRAW_HIDDEN_TYPEHASH = keccak256(
        "PqzPoolWithdrawHiddenSecondAuditor(bytes32 chainUid,address token,PqzPoolDigest root,PqzPoolDigest nullifier,PqzPoolDigest changeLeaf,PqzPoolDigest vMemo,bytes16 salt,bytes32 recipient,uint64 recipientKeyVersion,address relayer,uint64 fee,bytes32 feeRecipient,bytes32 openingsHash,PqzPoolDelivery delivery,uint64 validUntilBlock,bytes32 secondAuditorUA,uint64 secondAuditorKeyVersion,bytes32 payId)PqzPoolDelivery(uint8 kemScheme,bytes kemCt,bytes sealedNote,bytes creatorMemo)PqzPoolDigest(uint256 w0,uint256 w1)"
    );
    bytes32 internal constant WITHDRAW_STEP_A_TYPEHASH = keccak256(
        "PqzPoolWithdrawStepASecondAuditor(bytes32 chainUid,address token,PqzPoolDigest root,PqzPoolDigest aspRoot,PqzPoolDigest nullifier,PqzPoolDigest changeLeaf,PqzPoolDigest vMemo,bytes16 salt,bytes32 recipient,PqzPoolDigest cw,bytes8 wMemo,address relayer,uint64 fee,bytes32 feeRecipient,uint64 feeB,PqzPoolDelivery delivery,PqzPoolDigest linkCommit,uint64 feeL,uint64 validUntilBlock,bytes32 secondAuditorUA,bytes32 payId)PqzPoolDelivery(uint8 kemScheme,bytes kemCt,bytes sealedNote,bytes creatorMemo)PqzPoolDigest(uint256 w0,uint256 w1)"
    );
    bytes32 internal constant WITHDRAW_STEP_B_TYPEHASH = keccak256(
        "PqzPoolWithdrawStepBSecondAuditor(bytes32 chainUid,address token,PqzPoolDigest nullifier,uint64 recipientKeyVersion,bytes32 openingsHash,address relayer,bytes32 feeRecipient,uint64 validUntilBlock,uint64 secondAuditorKeyVersion)PqzPoolDigest(uint256 w0,uint256 w1)"
    );
    bytes32 internal constant PAY_WITH_TAX_TYPEHASH = keccak256(
        "PqzPoolPayWithTaxSecondAuditor(bytes32 chainUid,address token,PqzPoolDigest nullifier,bytes16 salt,bytes32 taxAccount,bytes32 feePayee,uint64 payeeKeyVersion,uint64 taxKeyVersion,uint64 feeKeyVersion,uint64 secondAuditorKeyVersion,uint8 taxClass,uint32 taxRateLo,uint64 taxFloor,uint32 taxRateHi,uint64 taxCap,uint64 minAmt,uint32 feeRateLo,uint64 feeFloor,bytes32 openingsHash,address relayer,bytes32 feeRecipient,uint64 validUntilBlock)PqzPoolDigest(uint256 w0,uint256 w1)"
    );

    function ctxOfWithdrawHidden(
        PqzPoolWithdrawHidden memory s,
        bytes32 secondAuditorUA,
        uint64 secondAuditorKeyVersion,
        bytes32 payId
    ) internal pure returns (bytes32) {
        return keccak256(
            bytes.concat(
                abi.encode(
                    WITHDRAW_HIDDEN_TYPEHASH,
                    s.chainUid,
                    s.token,
                    PqzPoolTyped.hashDigest(s.root),
                    PqzPoolTyped.hashDigest(s.nullifier),
                    PqzPoolTyped.hashDigest(s.changeLeaf),
                    PqzPoolTyped.hashDigest(s.vMemo)
                ),
                abi.encode(s.salt, s.recipient, s.recipientKeyVersion, s.relayer, s.fee, s.feeRecipient),
                abi.encode(s.openingsHash, PqzPoolTyped.hashDelivery(s.delivery), s.validUntilBlock),
                abi.encode(secondAuditorUA, secondAuditorKeyVersion, payId)
            )
        );
    }

    function ctxOfWithdrawStepA(PqzPoolWithdrawStepA memory s, bytes32 secondAuditorUA, bytes32 payId)
        internal
        pure
        returns (bytes32)
    {
        return keccak256(
            bytes.concat(
                abi.encode(
                    WITHDRAW_STEP_A_TYPEHASH,
                    s.chainUid,
                    s.token,
                    PqzPoolTyped.hashDigest(s.root),
                    PqzPoolTyped.hashDigest(s.aspRoot),
                    PqzPoolTyped.hashDigest(s.nullifier),
                    PqzPoolTyped.hashDigest(s.changeLeaf),
                    PqzPoolTyped.hashDigest(s.vMemo)
                ),
                abi.encode(
                    s.salt, s.recipient, PqzPoolTyped.hashDigest(s.cw), s.wMemo, s.relayer, s.fee, s.feeRecipient
                ),
                abi.encode(
                        s.feeB,
                        PqzPoolTyped.hashDelivery(s.delivery),
                        PqzPoolTyped.hashDigest(s.linkCommit),
                        s.feeL,
                        s.validUntilBlock
                    ),
                abi.encode(secondAuditorUA, payId)
            )
        );
    }

    function ctxOfWithdrawStepB(PqzPoolWithdrawStepB memory s, uint64 secondAuditorKeyVersion)
        internal
        pure
        returns (bytes32)
    {
        return keccak256(
            bytes.concat(
                abi.encode(
                    WITHDRAW_STEP_B_TYPEHASH,
                    s.chainUid,
                    s.token,
                    PqzPoolTyped.hashDigest(s.nullifier),
                    s.recipientKeyVersion
                ),
                abi.encode(s.openingsHash, s.relayer, s.feeRecipient, s.validUntilBlock, secondAuditorKeyVersion)
            )
        );
    }

    function ctxOfPayWithTax(PqzPoolPayWithTaxSecondAuditor memory s) internal pure returns (bytes32) {
        return keccak256(
            bytes.concat(
                abi.encode(PAY_WITH_TAX_TYPEHASH, s.chainUid, s.token, PqzPoolTyped.hashDigest(s.nullifier), s.salt),
                abi.encode(s.taxAccount, s.feePayee, s.payeeKeyVersion, s.taxKeyVersion, s.feeKeyVersion),
                abi.encode(s.secondAuditorKeyVersion, s.taxClass, s.taxRateLo, s.taxFloor, s.taxRateHi, s.taxCap),
                abi.encode(s.minAmt, s.feeRateLo, s.feeFloor, s.openingsHash),
                abi.encode(s.relayer, s.feeRecipient, s.validUntilBlock)
            )
        );
    }
}
