// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {MessageHashUtils} from "@openzeppelin/contracts/utils/cryptography/MessageHashUtils.sol";
import {MtxPipelineLib} from "../metatx/MtxPipelineLib.sol";
import {IMetaTx} from "../metatx/IMetaTx.sol";
import {MetaTxLib} from "../common/MetaTxLib.sol";
import {SigCheck} from "../common/SigCheck.sol";
import {IUARegistry} from "../ua/IUARegistry.sol";
import {UAKinds} from "../ua/UAKinds.sol";

/// @title `GovernanceRouter`'s checks of an op on another registry's nonce map (CTR-GOV-0033), in a linked library.
/// @notice **UNAUDITED.** Moved from `GovernanceRouterBase` for its size row (owner 2026-12-24), steps and errors unchanged.
///         Reached by `DELEGATECALL`: the nonces stay in the router's own storage at their pinned slot, and `msg.sender` is
///         the router's caller.
library GovernanceRouterLib {
    /// @custom:storage-location erc7201:scaas.govrouter.nonce
    /// @dev CTR-GOV-0033: the nonces of a derived id on a registry other than the router's own, keyed `(registry, id, lane)`.
    ///      The router's own registry and every native id keep `scaas.metatx` (`mtxNonce`), so `UACancelNonce` is unchanged.
    struct RouterNonceStorage {
        mapping(address registry => mapping(bytes32 from => mapping(uint256 batch => uint256))) nonce;
    }

    // keccak256(abi.encode(uint256(keccak256("scaas.govrouter.nonce")) - 1)) & ~bytes32(uint256(0xff))
    bytes32 private constant _NONCE_STORAGE = 0x3b7181b4a1cb09fc268151c43768a834fdadbe3ebbd3b129e4bbaea7d311e100;

    function nonces() internal pure returns (RouterNonceStorage storage $) {
        assembly ("memory-safe") { $.slot := _NONCE_STORAGE }
    }

    /// @dev `MtxPipelineLib.preNamedUA`'s steps in its order, for a derived id on a target whose registry `c.registry` is not
    ///      the router's own (CTR-GOV-0033): the envelope (`_checkEnvelope`'s rule; `from` is derived, so never this router),
    ///      the digest, the authorization on `c.registry`, the call shape, the nonce in `(c.registry, from)`'s map, the fee.
    ///      A registry that passes any id spends only its own map's nonces, never the router's own registry's.
    function preAt(
        MtxPipelineLib.Ctx memory c,
        bytes32 typehash,
        MtxPipelineLib.Envelope memory e,
        bytes memory args,
        MtxPipelineLib.CallFacts memory f,
        IUARegistry.UASig calldata auth
    ) public returns (MtxPipelineLib.Out memory o) {
        if (e.mode & MetaTxLib.MODE_RESTRICT_RELAYER != 0) {
            if (e.relayer != msg.sender) {
                revert IMetaTx.MetaTxUnauthorizedRelayer(e.relayer, msg.sender);
            }
            SigCheck.requireNotDelegated(msg.sender);
        }
        if (block.timestamp > e.validUntil) revert IMetaTx.MetaTxExpired(e.validUntil, block.timestamp);
        if (e.mode & ~MetaTxLib.MODE_KNOWN_MASK != 0 || e.mode & MetaTxLib.MODE_FEE_MASK > MetaTxLib.MODE_FEE_FIXED) {
            revert IMetaTx.MetaTxUnknownMode(e.mode);
        }
        mapping(uint256 => uint256) storage lane = nonces().nonce[c.registry][e.from];
        uint256 expected = lane[e.batch];
        if (expected != e.nonce) revert IMetaTx.MetaTxBadNonce(expected, e.nonce);
        o.digest = MessageHashUtils.toTypedDataHash(c.domainSeparator, MtxPipelineLib._namedHash(typehash, e, args));
        // `_authorize` of a derived id: `c.registry` is not 0 here (`registryFor` returned it for a non-zero env registry)
        IUARegistry(c.registry).requireAuthorized(e.from, UAKinds.PURPOSE_METATX, o.digest, auth);
        // `_close`: the allow-list verdict is `_facts`' true (the router's ops are on no list), then shape, nonce, fee
        MtxPipelineLib._checkCall(f.sel, f.len, f.feeClass, f.amountArg, f.staticLen, e.mode, f.supported);
        unchecked {
            ++lane[e.batch];
        }
        (o.fee, o.feeTo) = MtxPipelineLib._callFee(
            f.feeClass, f.basis, e.mode, e.fee, e.feeRecipient == address(0) ? msg.sender : e.feeRecipient
        );
    }
}
