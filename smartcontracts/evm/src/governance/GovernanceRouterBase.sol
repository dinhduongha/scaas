// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {MessageHashUtils} from "@openzeppelin/contracts/utils/cryptography/MessageHashUtils.sol";
import {UAMetaTxBase, UAMetaTxBaseCore} from "../metatx/UAMetaTxBase.sol";
import {MtxPipelineLib} from "../metatx/MtxPipelineLib.sol";
import {IUALedger} from "../metatx/IUALedger.sol";
import {IMetaTx} from "../metatx/IMetaTx.sol";
import {MetaTxLib} from "../common/MetaTxLib.sol";
import {SigCheck} from "../common/SigCheck.sol";
import {IUARegistry} from "../ua/IUARegistry.sol";
import {UAKinds} from "../ua/UAKinds.sol";
import {IOpenFactory} from "../factory/IOpenFactory.sol";
import {ChainEnvCode} from "../factory/ChainEnvCode.sol";
import {IGovernance} from "./IGovernance.sol";
import {IAdmin} from "./IAdmin.sol";
import {IGovernanceRouter} from "./IGovernanceRouter.sol";
import {GovernanceRouterLib} from "./GovernanceRouterLib.sol";

/// @title The typed structs of `GovernanceRouter` (spec `2026-11-04-governance-ua-identity.md` §3; governance spec §3.2): one
///        `UA<Op>` per op of the closed table, `from` first, `target` the first op word, then the op's own
///        parameters with `bytes32` identities, then the seven envelope words. Pinned by `GovRouterTypehash.t.sol`.
/// ua-mtx-merge T7 (R14): one struct per op, `UA<Op>`; the address `<Op>` structs left with their entries
///        (legacy/ua-mtx-merge/src/governance/; their hashes stay pinned as legacy pins).
library GovernanceRouterTypes {
    bytes32 internal constant GRANT_TERMS = keccak256(
        "GrantTerms(uint128 min,uint128 max,uint128 total,uint128 perWindow,uint32 window,uint64 validUntil,uint32 maxUses,bool delegable,bytes32 scope)"
    );

    // ---- the admin and the holder of a bit: every `GovernanceBase` contract
    bytes32 internal constant UA_GRANT_ROLE = keccak256(
        "UAGrantRole(bytes32 from,address target,uint8 bit,bytes32 account,bytes32 chainUid,uint256 batch,uint256 nonce,uint256 validUntil,uint32 mode,address relayer,uint256 fee,address feeRecipient)"
    );
    bytes32 internal constant UA_REVOKE_ROLE = keccak256(
        "UARevokeRole(bytes32 from,address target,uint8 bit,bytes32 account,bytes32 chainUid,uint256 batch,uint256 nonce,uint256 validUntil,uint32 mode,address relayer,uint256 fee,address feeRecipient)"
    );
    bytes32 internal constant UA_SET_GRANT = keccak256(
        "UASetGrant(bytes32 from,address target,uint8 bit,bytes32 holder,GrantTerms terms,bytes32 chainUid,uint256 batch,uint256 nonce,uint256 validUntil,uint32 mode,address relayer,uint256 fee,address feeRecipient)"
        "GrantTerms(uint128 min,uint128 max,uint128 total,uint128 perWindow,uint32 window,uint64 validUntil,uint32 maxUses,bool delegable,bytes32 scope)"
    );
    bytes32 internal constant UA_CANCEL_GRANT = keccak256(
        "UACancelGrant(bytes32 from,address target,uint8 bit,bytes32 account,bytes32 chainUid,uint256 batch,uint256 nonce,uint256 validUntil,uint32 mode,address relayer,uint256 fee,address feeRecipient)"
    );
    bytes32 internal constant UA_DISABLE_FEATURE = keccak256(
        "UADisableFeature(bytes32 from,address target,uint8 bit,bytes32 chainUid,uint256 batch,uint256 nonce,uint256 validUntil,uint32 mode,address relayer,uint256 fee,address feeRecipient)"
    );
    // CTR-GOV-0038: who may be granted a role from now on
    bytes32 internal constant UA_SET_ROLE_HOLDER_LEVEL = keccak256(
        "UASetRoleHolderLevel(bytes32 from,address target,uint8 level,bytes32 chainUid,uint256 batch,uint256 nonce,uint256 validUntil,uint32 mode,address relayer,uint256 fee,address feeRecipient)"
    );
    bytes32 internal constant UA_TRANSFER_ADMIN = keccak256(
        "UATransferAdmin(bytes32 from,address target,bytes32 newAdmin,bytes32 chainUid,uint256 batch,uint256 nonce,uint256 validUntil,uint32 mode,address relayer,uint256 fee,address feeRecipient)"
    );
    bytes32 internal constant UA_ACCEPT_ADMIN = keccak256(
        "UAAcceptAdmin(bytes32 from,address target,uint256 batch,uint256 nonce,uint256 validUntil,uint32 mode,address relayer,uint256 fee,address feeRecipient)"
    );
    bytes32 internal constant UA_RENOUNCE_ADMIN = keccak256(
        "UARenounceAdmin(bytes32 from,address target,bytes32 chainUid,uint256 batch,uint256 nonce,uint256 validUntil,uint32 mode,address relayer,uint256 fee,address feeRecipient)"
    );
    bytes32 internal constant UA_RENOUNCE_ROLE = keccak256(
        "UARenounceRole(bytes32 from,address target,uint8 bit,bytes32 chainUid,uint256 batch,uint256 nonce,uint256 validUntil,uint32 mode,address relayer,uint256 fee,address feeRecipient)"
    );

    // ---- the factory's creations (chain-neutral spec §4.4, S3; plan T76): `target` the chain's `OpenFactory`, the
    //      creation's named parameters, `initHash = keccak256(initArgs)` (`initCall` for an instance)
    bytes32 internal constant UA_CREATE_TOKEN = keccak256(
        "UACreateToken(bytes32 from,address target,uint8 kind,uint64 version,bytes32 initHash,bytes32 salt,uint256 batch,uint256 nonce,uint256 validUntil,uint32 mode,address relayer,uint256 fee,address feeRecipient)"
    );
    bytes32 internal constant UA_CREATE_DEX = keccak256(
        "UACreateDex(bytes32 from,address target,uint64 version,bytes32 initHash,bytes32 salt,uint256 batch,uint256 nonce,uint256 validUntil,uint32 mode,address relayer,uint256 fee,address feeRecipient)"
    );
    bytes32 internal constant UA_CREATE_INSTANCE = keccak256(
        "UACreateInstance(bytes32 from,address target,uint16 contractClass,uint16 kind,uint64 version,bytes32 initHash,bytes32 salt,uint256 batch,uint256 nonce,uint256 validUntil,uint32 mode,address relayer,uint256 fee,address feeRecipient)"
    );

    // ---- the powers on the token kinds
    bytes32 internal constant UA_MINT = keccak256(
        "UAMint(bytes32 from,address target,address to,uint256 amount,bytes32 chainUid,uint256 batch,uint256 nonce,uint256 validUntil,uint32 mode,address relayer,uint256 fee,address feeRecipient)"
    );
    bytes32 internal constant UA_MINT_TO_UA = keccak256(
        "UAMintToUA(bytes32 from,address target,bytes32 to,uint256 amount,bytes32 chainUid,uint256 batch,uint256 nonce,uint256 validUntil,uint32 mode,address relayer,uint256 fee,address feeRecipient)"
    );
    bytes32 internal constant UA_DISABLE_WRAP = keccak256(
        "UADisableWrap(bytes32 from,address target,address leg,bytes32 reason,bytes32 chainUid,uint256 batch,uint256 nonce,uint256 validUntil,uint32 mode,address relayer,uint256 fee,address feeRecipient)"
    );
    bytes32 internal constant UA_PROPOSE_RATE = keccak256(
        "UAProposeRate(bytes32 from,address target,address leg,uint96 num,uint96 den,bytes32 chainUid,uint256 batch,uint256 nonce,uint256 validUntil,uint32 mode,address relayer,uint256 fee,address feeRecipient)"
    );
    bytes32 internal constant UA_CANCEL_RATE = keccak256(
        "UACancelRate(bytes32 from,address target,bytes32 chainUid,uint256 batch,uint256 nonce,uint256 validUntil,uint32 mode,address relayer,uint256 fee,address feeRecipient)"
    );
    bytes32 internal constant UA_EXECUTE_RATE = keccak256(
        "UAExecuteRate(bytes32 from,address target,bytes32 chainUid,uint256 batch,uint256 nonce,uint256 validUntil,uint32 mode,address relayer,uint256 fee,address feeRecipient)"
    );

    // ---- the powers on the DEX
    bytes32 internal constant UA_SET_MARKET = keccak256(
        "UASetMarket(bytes32 from,address target,address base,address quote,bool listed,bytes32 chainUid,uint256 batch,uint256 nonce,uint256 validUntil,uint32 mode,address relayer,uint256 fee,address feeRecipient)"
    );
    bytes32 internal constant UA_SET_EXCHANGE_TARGET = keccak256(
        "UASetExchangeTarget(bytes32 from,address target,address exchangeTarget,bool listed,bytes32 chainUid,uint256 batch,uint256 nonce,uint256 validUntil,uint32 mode,address relayer,uint256 fee,address feeRecipient)"
    );
    bytes32 internal constant UA_SET_LISTED_ONLY = keccak256(
        "UASetListedOnly(bytes32 from,address target,bool on,bytes32 chainUid,uint256 batch,uint256 nonce,uint256 validUntil,uint32 mode,address relayer,uint256 fee,address feeRecipient)"
    );
    bytes32 internal constant UA_SET_FEE_SPLIT = keccak256(
        "UASetFeeSplit(bytes32 from,address target,uint32 relayerSharePpm,address treasury,bytes32 chainUid,uint256 batch,uint256 nonce,uint256 validUntil,uint32 mode,address relayer,uint256 fee,address feeRecipient)"
    );

    // ---- the controls of the regulated kinds 8-13 (plan T32; regulated-kinds spec §3.1, Q8): the direct entry's
    //      parameters; `UAOperatorTransfer` names the moved account `account`, as `from` is the signer's (CTR-GOV-0020)
    bytes32 internal constant UA_FREEZE = keccak256(
        "UAFreeze(bytes32 from,address target,bytes32 account,bytes32 ref,bytes32 recordId,bytes32 chainUid,uint256 batch,uint256 nonce,uint256 validUntil,uint32 mode,address relayer,uint256 fee,address feeRecipient)"
    );
    bytes32 internal constant UA_UNFREEZE = keccak256(
        "UAUnfreeze(bytes32 from,address target,bytes32 account,bytes32 ref,bytes32 chainUid,uint256 batch,uint256 nonce,uint256 validUntil,uint32 mode,address relayer,uint256 fee,address feeRecipient)"
    );
    bytes32 internal constant UA_FORCE_TRANSFER = keccak256(
        "UAForceTransfer(bytes32 from,address target,bytes32 recordId,uint256 amount,bytes32 chainUid,uint256 batch,uint256 nonce,uint256 validUntil,uint32 mode,address relayer,uint256 fee,address feeRecipient)"
    );
    bytes32 internal constant UA_PAUSE = keccak256(
        "UAPause(bytes32 from,address target,bytes32 ref,uint64 until,bytes32 chainUid,uint256 batch,uint256 nonce,uint256 validUntil,uint32 mode,address relayer,uint256 fee,address feeRecipient)"
    );
    bytes32 internal constant UA_UNPAUSE = keccak256(
        "UAUnpause(bytes32 from,address target,bytes32 ref,bytes32 chainUid,uint256 batch,uint256 nonce,uint256 validUntil,uint32 mode,address relayer,uint256 fee,address feeRecipient)"
    );
    bytes32 internal constant UA_RECORD_ORDER = keccak256(
        "UARecordOrder(bytes32 from,address target,bytes32 orderId,bytes32 documentHash,bytes32 subject,bytes32 beneficiary,uint256 maxAmount,uint64 freezeUntil,bytes32 chainUid,uint256 batch,uint256 nonce,uint256 validUntil,uint32 mode,address relayer,uint256 fee,address feeRecipient)"
    );
    bytes32 internal constant UA_REVOKE_ORDER = keccak256(
        "UARevokeOrder(bytes32 from,address target,bytes32 recordId,bytes32 reasonRef,bytes32 chainUid,uint256 batch,uint256 nonce,uint256 validUntil,uint32 mode,address relayer,uint256 fee,address feeRecipient)"
    );
    // ---- bit 23 `TAX` of the regulated kinds (pay-meta-tax spec §6.2), fee mode `NONE`
    bytes32 internal constant UA_SET_TAX_RATE = keccak256(
        "UASetTaxRate(bytes32 from,address target,uint32 ratePpm,bytes32 chainUid,uint256 batch,uint256 nonce,uint256 validUntil,uint32 mode,address relayer,uint256 fee,address feeRecipient)"
    );
    bytes32 internal constant UA_SET_TAX_RECIPIENT = keccak256(
        "UASetTaxRecipient(bytes32 from,address target,bytes32 taxRecipient,bytes32 chainUid,uint256 batch,uint256 nonce,uint256 validUntil,uint32 mode,address relayer,uint256 fee,address feeRecipient)"
    );
    // ---- the taxed confidential payment's configuration (PTX-0005 to PTX-0008; CTR-GOV-0035, CTR-GOV-0036), fee mode `NONE`
    bytes32 internal constant UA_SET_CONF_TAX_CLASS = keccak256(
        "UASetConfTaxClass(bytes32 from,address target,uint8 taxClass,uint8 taxMode,uint32 rateMinPpm,uint32 rateMaxPpm,bool capped,uint64 floor,bytes32 chainUid,uint256 batch,uint256 nonce,uint256 validUntil,uint32 mode,address relayer,uint256 fee,address feeRecipient)"
    );
    bytes32 internal constant UA_RETIRE_CONF_TAX_CLASS = keccak256(
        "UARetireConfTaxClass(bytes32 from,address target,uint8 taxClass,bytes32 chainUid,uint256 batch,uint256 nonce,uint256 validUntil,uint32 mode,address relayer,uint256 fee,address feeRecipient)"
    );
    bytes32 internal constant UA_SET_CONF_MIN_AMT = keccak256(
        "UASetConfMinAmt(bytes32 from,address target,uint64 minAmt,bytes32 chainUid,uint256 batch,uint256 nonce,uint256 validUntil,uint32 mode,address relayer,uint256 fee,address feeRecipient)"
    );
    bytes32 internal constant UA_SET_CONF_FEE_FLOORS = keccak256(
        "UASetConfFeeFloors(bytes32 from,address target,uint32 feeRatePpm,uint64 feeFloor,bytes32 chainUid,uint256 batch,uint256 nonce,uint256 validUntil,uint32 mode,address relayer,uint256 fee,address feeRecipient)"
    );
    bytes32 internal constant UA_SET_CONF_TAX_ACCOUNT = keccak256(
        "UASetConfTaxAccount(bytes32 from,address target,bytes32 account,bytes32 chainUid,uint256 batch,uint256 nonce,uint256 validUntil,uint32 mode,address relayer,uint256 fee,address feeRecipient)"
    );
    bytes32 internal constant UA_SET_TAX_ACCOUNT_OF = keccak256(
        "UASetTaxAccountOf(bytes32 from,address target,bytes32 seller,bytes32 account,bytes32 chainUid,uint256 batch,uint256 nonce,uint256 validUntil,uint32 mode,address relayer,uint256 fee,address feeRecipient)"
    );
    // ---- the PQZ verifier UA of the PQZ kinds 4, 5, 12, 13 (group 3f, PQZ verifier mode spec §4.2, §4.3): the admin's,
    //      no bit; fee mode `NONE`
    bytes32 internal constant UA_PQZ_SET_VERIFIER = keccak256(
        "UAPqzSetVerifier(bytes32 from,address target,bytes32 next,bytes32 chainUid,uint256 batch,uint256 nonce,uint256 validUntil,uint32 mode,address relayer,uint256 fee,address feeRecipient)"
    );
    bytes32 internal constant UA_PQZ_CANCEL_VERIFIER = keccak256(
        "UAPqzCancelVerifier(bytes32 from,address target,bytes32 chainUid,uint256 batch,uint256 nonce,uint256 validUntil,uint32 mode,address relayer,uint256 fee,address feeRecipient)"
    );
    bytes32 internal constant UA_PQZ_REVOKE_VERIFIER = keccak256(
        "UAPqzRevokeVerifier(bytes32 from,address target,bytes32 chainUid,uint256 batch,uint256 nonce,uint256 validUntil,uint32 mode,address relayer,uint256 fee,address feeRecipient)"
    );
    // ---- round 3t (CTR-PQZ-0036): the admin's verifier fee of an `OFFCHAIN` PQZ token, no bit; fee mode `NONE`
    bytes32 internal constant UA_SET_VERIFIER_FEE = keccak256(
        "UASetVerifierFee(bytes32 from,address target,uint64 next,bytes32 chainUid,uint256 batch,uint256 nonce,uint256 validUntil,uint32 mode,address relayer,uint256 fee,address feeRecipient)"
    );
    // ---- bit 24 `PQZ_PROOF` of the PQZ kinds 4, 5, 12, 13 (group 3h, PQZ proof path spec §5): any holder; fee mode `NONE`
    bytes32 internal constant UA_SET_PROOF_STORE = keccak256(
        "UASetProofStore(bytes32 from,address target,uint8 next,bytes32 chainUid,uint256 batch,uint256 nonce,uint256 validUntil,uint32 mode,address relayer,uint256 fee,address feeRecipient)"
    );
    // ---- bit 32 `AUDITOR` of the confidential kinds (set-auditor spec §8, CTR-GOV-0031): any holder; fee mode `NONE`; the new
    //      auditor's consent (Zether `pop`, PQZ `consent`) travels beside the struct, unsigned by the holder; `newKey` hashed
    //      into the struct as EIP-712 hashes `bytes`
    bytes32 internal constant UA_SET_AUDITOR_KEY = keccak256(
        "UASetAuditorKey(bytes32 from,address target,bytes newKey,uint32 epoch,bytes32 chainUid,uint256 batch,uint256 nonce,uint256 validUntil,uint32 mode,address relayer,uint256 fee,address feeRecipient)"
    );
    bytes32 internal constant UA_SET_AUDITOR_UA = keccak256(
        "UASetAuditorUA(bytes32 from,address target,bytes32 newAuditor,uint32 epoch,bytes32 chainUid,uint256 batch,uint256 nonce,uint256 validUntil,uint32 mode,address relayer,uint256 fee,address feeRecipient)"
    );
    // ---- ABS-0005, ABS-0006, the same bit: a confidential token's auditor list and its assignments; any holder; fee mode `NONE`.
    //      Five ops are every family's; `UAEnrolAuditorUA` is PQZ's, `consent` beside the struct as at `UASetAuditorUA`;
    //      `UAEnrolAuditorKey` is Zether's, `pop` beside the struct as at `UASetAuditorKey`
    bytes32 internal constant UA_ENROL_AUDITOR_UA = keccak256(
        "UAEnrolAuditorUA(bytes32 from,address target,bytes32 auditor,bytes32 chainUid,uint256 batch,uint256 nonce,uint256 validUntil,uint32 mode,address relayer,uint256 fee,address feeRecipient)"
    );
    bytes32 internal constant UA_ENROL_AUDITOR_KEY = keccak256(
        "UAEnrolAuditorKey(bytes32 from,address target,bytes key,bytes32 chainUid,uint256 batch,uint256 nonce,uint256 validUntil,uint32 mode,address relayer,uint256 fee,address feeRecipient)"
    );
    bytes32 internal constant UA_ENABLE_AUDITOR = keccak256(
        "UAEnableAuditor(bytes32 from,address target,bytes32 auditorUA,bytes32 chainUid,uint256 batch,uint256 nonce,uint256 validUntil,uint32 mode,address relayer,uint256 fee,address feeRecipient)"
    );
    bytes32 internal constant UA_DISABLE_AUDITOR = keccak256(
        "UADisableAuditor(bytes32 from,address target,bytes32 auditorUA,bytes32 chainUid,uint256 batch,uint256 nonce,uint256 validUntil,uint32 mode,address relayer,uint256 fee,address feeRecipient)"
    );
    bytes32 internal constant UA_SET_UA_AUDITOR = keccak256(
        "UASetUaAuditor(bytes32 from,address target,bytes32 ua,bytes32 auditorUA,bytes32 chainUid,uint256 batch,uint256 nonce,uint256 validUntil,uint32 mode,address relayer,uint256 fee,address feeRecipient)"
    );
    bytes32 internal constant UA_SET_UA_AUDITOR_GROUP = keccak256(
        "UASetUaAuditorGroup(bytes32 from,address target,bytes32 ua,uint32 group,bytes32 chainUid,uint256 batch,uint256 nonce,uint256 validUntil,uint32 mode,address relayer,uint256 fee,address feeRecipient)"
    );
    bytes32 internal constant UA_SET_GROUP_AUDITOR = keccak256(
        "UASetGroupAuditor(bytes32 from,address target,uint32 group,bytes32 auditorUA,bytes32 chainUid,uint256 batch,uint256 nonce,uint256 validUntil,uint32 mode,address relayer,uint256 fee,address feeRecipient)"
    );
    // ---- CTR-GOV-0034: the relay of a pool exclusion by bit 5 `FREEZE`'s holder, one op per entry shape; fee mode `NONE`. Each
    //      array signed as EIP-712 encodes it (`path`: the members' `hashStruct`s; `siblings`: the 32 words) and forwarded
    //      inline. The two forwarded selectors and `PqzPoolDigest`'s typehash are pinned here before either pool exists
    //      (CTR-GOV-0034's Change of 2026-12-02): each pool token pins its own `poolExclude` against them.
    bytes32 internal constant PQZ_POOL_DIGEST_TYPEHASH = keccak256("PqzPoolDigest(uint256 w0,uint256 w1)");
    bytes32 internal constant UA_PQZ_POOL_EXCLUDE = keccak256(
        "UAPqzPoolExclude(bytes32 from,address target,uint64 depositNo,bytes32 ref,PqzPoolDigest[] path,bytes32 chainUid,uint256 batch,uint256 nonce,uint256 validUntil,uint32 mode,address relayer,uint256 fee,address feeRecipient)"
        "PqzPoolDigest(uint256 w0,uint256 w1)"
    );
    bytes32 internal constant UA_ZETHER_POOL_EXCLUDE = keccak256(
        "UAZetherPoolExclude(bytes32 from,address target,bytes32 label,bytes32 ref,bytes32[32] siblings,bytes32 chainUid,uint256 batch,uint256 nonce,uint256 validUntil,uint32 mode,address relayer,uint256 fee,address feeRecipient)"
    );
    /// `poolExclude(uint64,bytes32,(uint256,uint256)[],bytes32)` (PQP-0037)
    bytes4 internal constant POOL_EXCLUDE_PQZ_SELECTOR = 0x034cfbb0;
    /// `poolExclude(bytes32,bytes32,bytes32[32],bytes32)` (ZAP-0025)
    bytes4 internal constant POOL_EXCLUDE_ZETHER_SELECTOR = 0x7f687dd7;
    bytes32 internal constant UA_OPERATOR_TRANSFER = keccak256(
        "UAOperatorTransfer(bytes32 from,address target,bytes32 account,bytes32 to,uint256 amount,bytes32 ref,bytes32 chainUid,uint256 batch,uint256 nonce,uint256 validUntil,uint32 mode,address relayer,uint256 fee,address feeRecipient)"
    );
    // ---- group 3l (wrap limits spec 2026-11-10 §9): the admin's limits (bit 25, the lists' switches of bit 26) and bit
    //      26's membership on the hybrids of the wrapped kinds; fee mode `NONE`. The leg array hashes as EIP-712 does: the
    //      concatenated struct hashes of `WrapLegLimits`, each over its four `WrapLimit` struct hashes.
    bytes32 internal constant WRAP_LIMIT = keccak256("WrapLimit(uint24 perUser,uint64 tokenWide,uint32 period)");
    bytes32 internal constant WRAP_LEG_LIMITS = keccak256(
        "WrapLegLimits(address underlying,uint8 unitExp,uint16 decayDays,WrapLimit wrapShort,WrapLimit wrapLong,WrapLimit unwrapShort,WrapLimit unwrapLong)"
        "WrapLimit(uint24 perUser,uint64 tokenWide,uint32 period)"
    );
    bytes32 internal constant UA_SET_WRAP_LIMITS = keccak256(
        "UASetWrapLimits(bytes32 from,address target,WrapLegLimits[] legs,bool netUnwrap,bool wrapList,bool unwrapList,bytes32 chainUid,uint256 batch,uint256 nonce,uint256 validUntil,uint32 mode,address relayer,uint256 fee,address feeRecipient)"
        "WrapLegLimits(address underlying,uint8 unitExp,uint16 decayDays,WrapLimit wrapShort,WrapLimit wrapLong,WrapLimit unwrapShort,WrapLimit unwrapLong)"
        "WrapLimit(uint24 perUser,uint64 tokenWide,uint32 period)"
    );
    // ---- round 3zc (CTR-GOV-0030): the admin's two supply caps of the wrapped kinds (bit 31), fee mode `NONE`; every op of a
    //      role holder or the admin signs the target's chain word (CTR-GOV-0028 and its Change of round 3zb + 3zc)
    bytes32 internal constant UA_SET_MAX_SUPPLY = keccak256(
        "UASetMaxSupply(bytes32 from,address target,uint256 maxSupply,bytes32 chainUid,uint256 batch,uint256 nonce,uint256 validUntil,uint32 mode,address relayer,uint256 fee,address feeRecipient)"
    );
    bytes32 internal constant UA_SET_MAX_WRAP_SUPPLY = keccak256(
        "UASetMaxWrapSupply(bytes32 from,address target,uint256 maxWrapSupply,bytes32 chainUid,uint256 batch,uint256 nonce,uint256 validUntil,uint32 mode,address relayer,uint256 fee,address feeRecipient)"
    );
    bytes32 internal constant UA_SET_WRAP_MEMBER = keccak256(
        "UASetWrapMember(bytes32 from,address target,bytes32 account,bool canWrap,bool canUnwrap,bytes32 chainUid,uint256 batch,uint256 nonce,uint256 validUntil,uint32 mode,address relayer,uint256 fee,address feeRecipient)"
    );
    // ---- round 3s (CTR-GOV-0024, spec 2026-11-10-token-lists.md §5.3, §6.2): the lists and `enableFeature` of kinds 8-13
    bytes32 internal constant UA_SET_ALLOWED = keccak256(
        "UASetAllowed(bytes32 from,address target,bytes32[] accounts,bool on,bytes32 chainUid,uint256 batch,uint256 nonce,uint256 validUntil,uint32 mode,address relayer,uint256 fee,address feeRecipient)"
    );
    bytes32 internal constant UA_SET_DENIED = keccak256(
        "UASetDenied(bytes32 from,address target,bytes32[] accounts,bool on,bytes32 chainUid,uint256 batch,uint256 nonce,uint256 validUntil,uint32 mode,address relayer,uint256 fee,address feeRecipient)"
    );
    bytes32 internal constant UA_ENABLE_FEATURE = keccak256(
        "UAEnableFeature(bytes32 from,address target,uint8 bit,bytes32 chainUid,uint256 batch,uint256 nonce,uint256 validUntil,uint32 mode,address relayer,uint256 fee,address feeRecipient)"
    );

    // ---- round 3r (CTR-GOV-0023, spec 2026-11-10-admin-not-owner.md §5.4, §5.6, §13.3): the admin ops of `OpenFactory` and
    //      of a `ComplianceRegistry` (its KYC provider's `setCompliance` too); `target` the factory or the registry, then the
    //      direct entry's parameters, the ids flat. `Env` hashes as EIP-712 does (each array the `keccak256` of its 32-byte
    //      words), a `string reason` as `keccak256(bytes(reason))`; the approval's expiry is `until` (`validUntil` is E's).
    bytes32 internal constant ENV = keccak256(
        "Env(address registry,address smartKeyAccountImpl,bool hedera,address[] deps,bytes32[] params,address[] libs,bytes32[] libCodeHashes)"
    );
    bytes32 internal constant UA_PUBLISH_TOKEN_ENV = keccak256(
        "UAPublishTokenEnv(bytes32 from,address target,uint8 kind,uint16 envVersion,bytes32 chainUid,Env env,uint256 batch,uint256 nonce,uint256 validUntil,uint32 mode,address relayer,uint256 fee,address feeRecipient)"
        "Env(address registry,address smartKeyAccountImpl,bool hedera,address[] deps,bytes32[] params,address[] libs,bytes32[] libCodeHashes)"
    );
    bytes32 internal constant UA_PUBLISH_DEX_ENV = keccak256(
        "UAPublishDexEnv(bytes32 from,address target,uint16 envVersion,bytes32 chainUid,Env env,uint256 batch,uint256 nonce,uint256 validUntil,uint32 mode,address relayer,uint256 fee,address feeRecipient)"
        "Env(address registry,address smartKeyAccountImpl,bool hedera,address[] deps,bytes32[] params,address[] libs,bytes32[] libCodeHashes)"
    );
    bytes32 internal constant UA_PUBLISH_CLASS_ENV = keccak256(
        "UAPublishClassEnv(bytes32 from,address target,uint16 contractClass,uint16 kind,uint16 envVersion,bytes32 chainUid,Env env,uint256 batch,uint256 nonce,uint256 validUntil,uint32 mode,address relayer,uint256 fee,address feeRecipient)"
        "Env(address registry,address smartKeyAccountImpl,bool hedera,address[] deps,bytes32[] params,address[] libs,bytes32[] libCodeHashes)"
    );
    bytes32 internal constant UA_APPROVE_TOKEN_RELEASE = keccak256(
        "UAApproveTokenRelease(bytes32 from,address target,uint8 kind,uint64 version,uint16 envVersion,bytes32 initcodeHash,bytes32 implArgsHash,bytes32 chainUid,address factory,uint32 adminGeneration,uint64 until,uint256 batch,uint256 nonce,uint256 validUntil,uint32 mode,address relayer,uint256 fee,address feeRecipient)"
    );
    bytes32 internal constant UA_APPROVE_DEX_RELEASE = keccak256(
        "UAApproveDexRelease(bytes32 from,address target,uint64 version,uint16 envVersion,bytes32 initcodeHash,bytes32 implArgsHash,bytes32 chainUid,address factory,uint32 adminGeneration,uint64 until,uint256 batch,uint256 nonce,uint256 validUntil,uint32 mode,address relayer,uint256 fee,address feeRecipient)"
    );
    bytes32 internal constant UA_APPROVE_RELEASE = keccak256(
        "UAApproveRelease(bytes32 from,address target,uint16 contractClass,uint16 kind,uint64 version,uint16 envVersion,bytes4 initSelector,bytes4 interfaceId,bytes32 initcodeHash,bytes32 implArgsHash,bytes32 chainUid,address factory,uint32 adminGeneration,uint64 until,uint256 batch,uint256 nonce,uint256 validUntil,uint32 mode,address relayer,uint256 fee,address feeRecipient)"
    );
    bytes32 internal constant UA_REVOKE_APPROVAL = keccak256(
        "UARevokeApproval(bytes32 from,address target,bytes32 key,bytes32 chainUid,uint256 batch,uint256 nonce,uint256 validUntil,uint32 mode,address relayer,uint256 fee,address feeRecipient)"
    );
    bytes32 internal constant UA_DEPRECATE_TOKEN = keccak256(
        "UADeprecateToken(bytes32 from,address target,uint8 kind,uint64 version,bytes32 chainUid,string reason,uint256 batch,uint256 nonce,uint256 validUntil,uint32 mode,address relayer,uint256 fee,address feeRecipient)"
    );
    bytes32 internal constant UA_DEPRECATE_DEX = keccak256(
        "UADeprecateDex(bytes32 from,address target,uint64 version,bytes32 chainUid,string reason,uint256 batch,uint256 nonce,uint256 validUntil,uint32 mode,address relayer,uint256 fee,address feeRecipient)"
    );
    bytes32 internal constant UA_DEPRECATE_RELEASE = keccak256(
        "UADeprecateRelease(bytes32 from,address target,uint16 contractClass,uint16 kind,uint64 version,bytes32 chainUid,string reason,uint256 batch,uint256 nonce,uint256 validUntil,uint32 mode,address relayer,uint256 fee,address feeRecipient)"
    );
    bytes32 internal constant UA_SET_TOKEN_KIND_ENABLED = keccak256(
        "UASetTokenKindEnabled(bytes32 from,address target,uint8 kind,bool on,bytes32 chainUid,uint256 batch,uint256 nonce,uint256 validUntil,uint32 mode,address relayer,uint256 fee,address feeRecipient)"
    );
    bytes32 internal constant UA_SET_CLASS_KIND_ENABLED = keccak256(
        "UASetClassKindEnabled(bytes32 from,address target,uint16 contractClass,uint16 kind,bool on,bytes32 chainUid,uint256 batch,uint256 nonce,uint256 validUntil,uint32 mode,address relayer,uint256 fee,address feeRecipient)"
    );
    bytes32 internal constant UA_SET_KYC_PROVIDER = keccak256(
        "UASetKycProvider(bytes32 from,address target,bytes32 provider,bool enabled,bytes32 chainUid,uint256 batch,uint256 nonce,uint256 validUntil,uint32 mode,address relayer,uint256 fee,address feeRecipient)"
    );
    bytes32 internal constant UA_SET_COMPLIANCE = keccak256(
        "UASetCompliance(bytes32 from,address target,bytes32[] accounts,uint64[] flags,uint64[] until,bytes32 chainUid,uint256 batch,uint256 nonce,uint256 validUntil,uint32 mode,address relayer,uint256 fee,address feeRecipient)"
    );
    // CTR-GOV-0027: the entries as one named struct `ChainEntries`, then the factory's `chainUid`
    bytes32 internal constant CHAIN_ENTRIES = keccak256(
        "ChainEntries(address relayFeeRouter,bytes32 relayFeeRouterCodeHash,bytes32 relayFeeExecutorCodeHash,address complianceRegistry,bytes32 complianceRegistryCodeHash,address smartKeyAccountFactory,bytes32 smartKeyAccountFactoryCodeHash,address zetherStatements,bytes32 zetherStatementsCodeHash)"
    );
    bytes32 internal constant UA_SET_CHAIN_ENTRIES = keccak256(
        "UASetChainEntries(bytes32 from,address target,ChainEntries entries,bytes32 chainUid,uint256 batch,uint256 nonce,uint256 validUntil,uint32 mode,address relayer,uint256 fee,address feeRecipient)"
        "ChainEntries(address relayFeeRouter,bytes32 relayFeeRouterCodeHash,bytes32 relayFeeExecutorCodeHash,address complianceRegistry,bytes32 complianceRegistryCodeHash,address smartKeyAccountFactory,bytes32 smartKeyAccountFactoryCodeHash,address zetherStatements,bytes32 zetherStatementsCodeHash)"
    );

    // ---- the keyed cancel (CTR-GOV-0033 Change, owner 2026-11-24): `lane` of `from` in the map the router checks for an op on
    //      `target`; no chain word (the router calls no target)
    bytes32 internal constant UA_CANCEL_NONCE_FOR = keccak256(
        "UACancelNonceFor(bytes32 from,address target,uint256 lane,uint256 batch,uint256 nonce,uint256 validUntil,uint32 mode,address relayer,uint256 fee,address feeRecipient)"
    );
}

/// @title What every governance router of a chain shares (CTR-GOV-0015 Change, owner 2026-11-04): the flow and the owner's and
///        a holder's ops of `IGovernance`, which every `GovernanceBase` contract has. `GovernanceRouter` adds the powers of
///        SCaaS's kinds (the regulated kinds' controls among them, plan T32, regulated-kinds spec Q8) and the DEX; a router
///        for other powers (an application's bits 128-255) is another child of this base, named by the governed contract's
///        `GOV_ROUTER` (`Env.govRouter` for a release).
/// @notice No admin, no state of its own, no `receive`: it holds nothing. Fee mode `NONE` (`supportedModes() == 0x03`), every
///         entry relayable at fee 0. Each op is one signed entry `mtx<Op>(UAEnvelope, target, <op params>, UASig)` over `UA<Op>`
///         (ua-mtx-merge T7, R14: the `ua<Op>` body under the `mtx<Op>` name; the address `Envelope` + `bytes` forms are in
///         legacy): a native id signs with its own key and no registry call, a derived id (a PQ key, an `msig`, …) through
///         the registry; `target` a signed word. One flow: the lock, the signature and the nonce (`MtxPipelineLib.preNamedUA`), the
///         transient pair `(subject, target)`, the typed call `target.<op>(…)`, the pair cleared; a reverting target
///         reverts the whole call, the nonce included. `subject()` names the subject only to the live target. No generic
///         path: `executeMetaTransaction`, `mtxExecute` and `mtxBatch` refuse; the router's ops are on neither allow-list.
///         `cancelNonce` and the ordered `mtxCancelNonce(UAEnvelope, lane, UASig)` stay.
///         G1 (CTR-GOV-0033, owner 2026-11-24): a derived signer is checked on the registry of the op's target, `registryFor`:
///         the env registry the factory wrote into a target it made, else the router's own; its nonce is keyed by that
///         registry (`mtxNonceFor`). A native signer uses no registry and keeps the one map. **UNAUDITED.**
abstract contract GovernanceRouterBase is UAMetaTxBase, IGovernanceRouter {
    /// @notice A signed op names a `target` with no code: the call would do nothing and spend the nonce.
    error TargetHasNoCode(address target);
    // raised by `GovernanceRouterLib.preAt` for this router since its checks moved there (metatx-split R4: a client decodes them
    // from the router's ABI)
    error FeeExceedsCap(uint256 feeAmount, uint256 cap);
    error FeeRecipientRequired();
    error ModeFeeInvalid(uint32 mode);
    error ShieldPoolNotPayable();
    error TransferToSelf();
    error UAPoolNotPayable();
    // raised by `MtxPipelineLib.preNamedUA` for this router: a gas-starved ERC-1271 check, a derived id where no registry is
    // set, the id 0 (`script/modules/face_errors.py` holds this list against the linked libraries)
    error SigCheckGasStarved(uint256 cap, uint256 gasLeft);
    error UALedgerOff();
    error UANotRegistered(bytes32 ua);
    // passed on from the registry's `requireAuthorized`
    error UAKeyNotCached(bytes32 ua);
    error UAUnauthorized(bytes32 ua);
    error UAVerifyGas();

    /// @notice `mtxCancelNonceFor` bumped `ua`'s lane `batch` in `registry`'s keyed map (CTR-GOV-0033): `newNonce` its next nonce.
    event UANonceCancelledAt(bytes32 indexed ua, address indexed registry, uint256 indexed batch, uint256 newNonce);

    // Transient slots, written as literals (assembly takes no keccak256 constant).
    bytes32 private constant _SUBJECT = 0x20935f8cb59257160a8ea6e9f7009952d0d53b805b693a0e0c04a129f2a5ab0e; // keccak256("scaas.govrouter.subject")
    bytes32 private constant _TARGET = 0xa1dd93cf1660937b99999b07adb12f34b563f6b0925eff1ae679d08fb0b5a482; // keccak256("scaas.govrouter.target")

    /// @notice The chain's `OpenFactory` (0 = none: every target gets the router's own registry). Deployed before the
    ///         router; `configureChain`'s code-hash pin covers this immutable, and since G-3 `configureChain` also reads
    ///         `factory()` and refuses a router that names another factory (`OpenFactoryLib.checkRouter`).
    address private immutable _FACTORY;

    constructor(
        string memory domainName,
        bytes32 chainUid_,
        address registry_,
        address smartKeyAccountImpl_,
        bool hedera_,
        address factory_
    ) UAMetaTxBaseCore(domainName, chainUid_, registry_, smartKeyAccountImpl_, hedera_) {
        _FACTORY = factory_;
    }

    function factory() external view returns (address) {
        return _FACTORY;
    }

    /// @notice The registry a derived signer of an op on `target` is checked on (G1, CTR-GOV-0033): when `target` has the
    ///         clone form (EIP-1167 prefix and suffix) and the factory's index names it (`infoOf(target).addr == target`),
    ///         the registry at code offset 77 of its env (`ChainEnvCode`), written by the factory, when not 0; else the
    ///         router's own (the factory itself, a compliance registry, anything the factory did not make). Never what the
    ///         target answers.
    function registryFor(address target) public view returns (address) {
        address own = _registry();
        address f = _FACTORY;
        if (f == address(0)) return own;
        address r = _cloneRegistry(target);
        if (r == address(0) || r == own) return own;
        if (IOpenFactory(f).infoOf(target).addr != target) return own;
        return r;
    }

    /// @notice The next nonce of `from` on `lane` for an op on `target`: `mtxNonce` for a native id or the router's own
    ///         registry, else the `(registryFor(target), from)` map (CTR-GOV-0033).
    function mtxNonceFor(address target, bytes32 from, uint256 lane) external view returns (uint256) {
        if (UAKinds.inNativeSpace(from)) return _nonce(from, lane);
        address r = registryFor(target);
        return r == _registry() ? _nonce(from, lane) : GovernanceRouterLib.nonces().nonce[r][from][lane];
    }

    /// @dev The env registry in `t`'s code when it has the clone form, else 0.
    function _cloneRegistry(address t) private view returns (address r) {
        uint256 off = ChainEnvCode.OFF_REGISTRY;
        assembly ("memory-safe") {
            let m := mload(0x40)
            extcodecopy(t, m, 0, add(off, 20))
            if and(
                eq(shr(176, mload(m)), 0x363d3d373d3d3d363d73),
                eq(shr(136, mload(add(m, 30))), 0x5af43d82803e903d91602b57fd5bf3)
            ) { r := shr(96, mload(add(m, off))) }
        }
    }

    /// @notice The subject of the live call, to the live target only; 0 to any other caller and outside a call.
    function subject() external view returns (bytes32 s) {
        address t;
        assembly ("memory-safe") { t := tload(_TARGET) }
        if (msg.sender == t) {
            assembly ("memory-safe") { s := tload(_SUBJECT) }
        }
    }

    /// @notice The EIP-1167 clone code hash of the chain's `SmartKeyAccount` implementation (0 = none), as the UA registry's
    ///         `smartKeyCloneHash()`: `OpenFactory.configureChain` requires the two equal (spec 2026-11-10-admin-not-owner.md §13.4).
    function smartKeyCloneHash() external view returns (bytes32) {
        return _mtxCtx().skaCloneCodehash;
    }

    // ------------------------------------------------------------------ the admin and a holder (IGovernance)

    /// @dev CTR-GOV-0028 (owner 2026-11-13): every admin op signs the target's chain word as its direct entry takes it, the
    ///      last op field, and forwards it; the target checks it.
    function mtxGrantRole(
        MetaTxLib.UAEnvelope calldata e,
        address target,
        uint8 bit,
        bytes32 account,
        bytes32 chainUid,
        IUARegistry.UASig calldata auth
    ) external {
        _ua(
            GovernanceRouterTypes.UA_GRANT_ROLE,
            e,
            target,
            IGovernance.grantRole.selector,
            abi.encode(bit, account, chainUid),
            auth
        );
    }

    function mtxRevokeRole(
        MetaTxLib.UAEnvelope calldata e,
        address target,
        uint8 bit,
        bytes32 account,
        bytes32 chainUid,
        IUARegistry.UASig calldata auth
    ) external {
        _ua(
            GovernanceRouterTypes.UA_REVOKE_ROLE,
            e,
            target,
            IGovernance.revokeRole.selector,
            abi.encode(bit, account, chainUid),
            auth
        );
    }

    function mtxSetGrant(
        MetaTxLib.UAEnvelope calldata e,
        address target,
        uint8 bit,
        bytes32 holder,
        IGovernance.GrantTerms calldata terms,
        bytes32 chainUid,
        IUARegistry.UASig calldata auth
    ) external {
        _uaCall(
            GovernanceRouterTypes.UA_SET_GRANT,
            e,
            target,
            abi.encode(bit, holder, _termsHash(terms), chainUid),
            abi.encodeCall(IGovernance.setGrant, (bit, holder, terms, chainUid)),
            auth
        );
    }

    function mtxCancelGrant(
        MetaTxLib.UAEnvelope calldata e,
        address target,
        uint8 bit,
        bytes32 account,
        bytes32 chainUid,
        IUARegistry.UASig calldata auth
    ) external {
        _ua(
            GovernanceRouterTypes.UA_CANCEL_GRANT,
            e,
            target,
            IGovernance.cancelGrant.selector,
            abi.encode(bit, account, chainUid),
            auth
        );
    }

    function mtxDisableFeature(
        MetaTxLib.UAEnvelope calldata e,
        address target,
        uint8 bit,
        bytes32 chainUid,
        IUARegistry.UASig calldata auth
    ) external {
        _ua(
            GovernanceRouterTypes.UA_DISABLE_FEATURE,
            e,
            target,
            IGovernance.disableFeature.selector,
            abi.encode(bit, chainUid),
            auth
        );
    }

    /// @notice CTR-GOV-0038: the target's role-holder level (`setRoleHolderLevel`), its admin's op. Fee mode `NONE`.
    function mtxSetRoleHolderLevel(
        MetaTxLib.UAEnvelope calldata e,
        address target,
        uint8 level,
        bytes32 chainUid,
        IUARegistry.UASig calldata auth
    ) external {
        _ua(
            GovernanceRouterTypes.UA_SET_ROLE_HOLDER_LEVEL,
            e,
            target,
            IGovernance.setRoleHolderLevel.selector,
            abi.encode(level, chainUid),
            auth
        );
    }

    /// @notice The target's chain word as its direct entry takes it (CTR-GOV-0027): signed and forwarded; one op for every
    ///         `IAdmin` contract (a governed contract, the factory, a compliance registry).
    function mtxTransferAdmin(
        MetaTxLib.UAEnvelope calldata e,
        address target,
        bytes32 newAdmin,
        bytes32 chainUid,
        IUARegistry.UASig calldata auth
    ) external {
        _ua(
            GovernanceRouterTypes.UA_TRANSFER_ADMIN,
            e,
            target,
            IAdmin.transferAdmin.selector,
            abi.encode(newAdmin, chainUid),
            auth
        );
    }

    function mtxAcceptAdmin(MetaTxLib.UAEnvelope calldata e, address target, IUARegistry.UASig calldata auth) external {
        _ua(GovernanceRouterTypes.UA_ACCEPT_ADMIN, e, target, IAdmin.acceptAdmin.selector, "", auth);
    }

    /// @notice The target's chain word as its direct entry takes it (Fable recheck-2 P3-1): signed and forwarded.
    function mtxRenounceAdmin(
        MetaTxLib.UAEnvelope calldata e,
        address target,
        bytes32 chainUid,
        IUARegistry.UASig calldata auth
    ) external {
        _ua(
            GovernanceRouterTypes.UA_RENOUNCE_ADMIN,
            e,
            target,
            IGovernance.renounceAdmin.selector,
            abi.encode(chainUid),
            auth
        );
    }

    /// @notice The holder's own; the target's chain word signed and forwarded (CTR-GOV-0028, owner 2026-11-13).
    function mtxRenounceRole(
        MetaTxLib.UAEnvelope calldata e,
        address target,
        uint8 bit,
        bytes32 chainUid,
        IUARegistry.UASig calldata auth
    ) external {
        _ua(
            GovernanceRouterTypes.UA_RENOUNCE_ROLE,
            e,
            target,
            IGovernance.renounceRole.selector,
            abi.encode(bit, chainUid),
            auth
        );
    }

    // ------------------------------------------------------------------ the keyed cancel (CTR-GOV-0033)

    /// @notice The ordered cancel of `e.from`'s `lane` in the map the router checks for an op on `target` (CTR-GOV-0033 Change,
    ///         owner 2026-11-24), over `UACancelNonceFor`: so a derived signer on another registry's map can kill an op it
    ///         signed and did not send. The registry is `registryFor(target)`, as for the op itself, never one the caller
    ///         names; the router calls nothing. Where that is the router's own map (a native id, or a target of the router's
    ///         registry) it does what `mtxCancelNonce` does (`UANonceCancelled`); else the cancel's own nonce is spent and `lane`
    ///         bumped by one in `(registryFor(target), from)`'s map (`GovernanceRouterLib.preAt`, `UANonceCancelledAt`). Fee mode `NONE`, as every op.
    ///         A target with no code is `TargetHasNoCode`, as for an op (G-7 of the re-review, 2026-11-25): a cancel signed for
    ///         an address the factory has not created yet would run in the router's own map now and again in the keyed map once
    ///         the factory creates it there.
    function mtxCancelNonceFor(
        MetaTxLib.UAEnvelope calldata e,
        address target,
        uint256 lane,
        IUARegistry.UASig calldata auth
    ) external {
        if (target.code.length == 0) revert TargetHasNoCode(target);
        bool outer = _enter();
        (MtxPipelineLib.Out memory o, address r) = _pre(
            GovernanceRouterTypes.UA_CANCEL_NONCE_FOR,
            e,
            target,
            abi.encode(target, lane),
            abi.encodeCall(IMetaTx.cancelNonce, (lane)),
            auth
        );
        if (r == _registry()) {
            emit IUALedger.UANonceCancelled(e.from, lane, _bumpNonce(e.from, lane));
        } else {
            uint256 n;
            unchecked {
                n = ++GovernanceRouterLib.nonces().nonce[r][e.from][lane];
            }
            emit UANonceCancelledAt(e.from, r, lane, n);
        }
        emit IUALedger.UAMetaTransactionExecuted(e.from, msg.sender, e.batch, e.nonce, o.digest, o.feeTo, o.fee);
        _exit(outer);
    }

    // ------------------------------------------------------------------ no generic path (governance spec §3.6, B-14)

    /// @dev `executeMetaTransaction`: an op signed as a `bytes data` blob is refused, whatever it calls.
    function _execute(MetaTxLib.MetaTransaction memory m, bytes calldata)
        internal
        pure
        override
        returns (bytes memory)
    {
        revert MtxSelectorNotAllowed(bytes4(m.data));
    }

    /// @dev The generic entries on ids refuse likewise (ua-mtx-merge T1: the `uaExecute` / `uaBatch` refusals, renamed).
    function _mtxExecuteBody(MetaTxLib.UAMetaTransaction calldata m, IUARegistry.UASig calldata)
        internal
        pure
        override
        returns (bytes memory)
    {
        revert MtxSelectorNotAllowed(bytes4(m.data));
    }

    function _mtxBatchBody(MetaTxLib.UAMetaTransaction[] calldata, IUARegistry.UASig[] calldata)
        internal
        pure
        override
        returns (bool)
    {
        revert MtxSelectorNotAllowed(bytes4(0));
    }

    /// @notice Empty: the generic path refuses every call (`_execute`, `mtxExecute`, `mtxBatch`), `cancelNonce` included, so
    ///         the router publishes no allow-list row; its typed entries are no row either (governance spec §3.2). The
    ///         node's list for the router equals this, both directions.
    function _mtxSelectorsBody() internal pure override returns (bytes4[] memory, uint8[] memory, uint8[] memory) {}

    // ------------------------------------------------------------------ the flow

    /// @dev An op whose struct words after `target` are the call's arguments.
    function _ua(
        bytes32 typehash,
        MetaTxLib.UAEnvelope calldata e,
        address target,
        bytes4 sel,
        bytes memory args,
        IUARegistry.UASig calldata auth
    ) internal {
        _uaCall(typehash, e, target, args, bytes.concat(sel, args), auth);
    }

    /// @dev One flow for every subject (ua-mtx-merge T7, R14; `MtxPipelineLib._authorize`, invariant 1): a native id by its
    ///      own key, no registry call (EOA, ERC-1271, HIP-632 on Hedera; R17), the subject `pad(addr)` as the retired
    ///      `_mtxCall` wrote it, so `_govSubject()` is unchanged (spec §3.1); a derived id through `requireAuthorized` under
    ///      `PURPOSE_METATX`, the subject that id. The `UA…` event only (R18).
    function _uaCall(
        bytes32 typehash,
        MetaTxLib.UAEnvelope calldata e,
        address target,
        bytes memory words,
        bytes memory data,
        IUARegistry.UASig calldata auth
    ) internal {
        bool outer = _enter();
        (MtxPipelineLib.Out memory o,) = _pre(typehash, e, target, _signed(target, words), data, auth);
        _call(e.from, target, data);
        emit IUALedger.UAMetaTransactionExecuted(e.from, msg.sender, e.batch, e.nonce, o.digest, o.feeTo, o.fee);
        _exit(outer);
    }

    /// @dev The checks of an op (and of the keyed cancel) on the registry `r` it is checked on: a native id the router's own
    ///      (no registry call), a derived id `registryFor(target)`; the router's own map through `preNamedUA`, any other
    ///      registry's through `GovernanceRouterLib.preAt`. `args` the struct's words after `from`, `data` the call whose facts are checked.
    function _pre(
        bytes32 typehash,
        MetaTxLib.UAEnvelope calldata e,
        address target,
        bytes memory args,
        bytes memory data,
        IUARegistry.UASig calldata auth
    ) private returns (MtxPipelineLib.Out memory o, address r) {
        MtxPipelineLib.Envelope memory env = MtxPipelineLib.Envelope(
            e.from, 0, e.batch, e.nonce, e.validUntil, e.mode, e.relayer, e.fee, e.feeRecipient
        );
        MtxPipelineLib.Ctx memory c = _mtxCtx();
        r = UAKinds.inNativeSpace(e.from) ? c.registry : registryFor(target);
        if (r == c.registry) {
            o = MtxPipelineLib.preNamedUA(c, typehash, env, args, _facts(data), auth);
        } else {
            c.registry = r;
            o = GovernanceRouterLib.preAt(c, typehash, env, args, _facts(data), auth);
        }
    }

    /// @dev The struct's words after `from`: `target`, then the op's.
    function _signed(address target, bytes memory words) private pure returns (bytes memory) {
        return bytes.concat(bytes32(uint256(uint160(target))), words);
    }

    /// @dev Step 3 of the pipeline for a typed op: fee class `ABSOLUTE`, on the UA allowlist of this entry only, against
    ///      `supportedModes()` (fee mode `NONE`).
    function _facts(bytes memory data) private view returns (MtxPipelineLib.CallFacts memory) {
        return
            MtxPipelineLib.CallFacts(
                bytes4(data), data.length, FEE_CLASS_ABSOLUTE, 0, 0, 0, true, _supportedModesBody()
            );
    }

    function _termsHash(IGovernance.GrantTerms calldata t) private pure returns (bytes32) {
        return keccak256(abi.encode(GovernanceRouterTypes.GRANT_TERMS, t));
    }

    /// @dev The pair lives exactly as long as the typed call; a failed call reverts with the target's own data.
    function _call(bytes32 s, address target, bytes memory data) private {
        if (target.code.length == 0) revert TargetHasNoCode(target);
        assembly ("memory-safe") {
            tstore(_SUBJECT, s)
            tstore(_TARGET, target)
        }
        (bool ok, bytes memory ret) = target.call(data);
        assembly ("memory-safe") {
            tstore(_SUBJECT, 0)
            tstore(_TARGET, 0)
        }
        if (!ok) {
            assembly ("memory-safe") { revert(add(ret, 32), mload(ret)) }
        }
    }
}
