// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {MessageHashUtils} from "@openzeppelin/contracts/utils/cryptography/MessageHashUtils.sol";
import {
    IFactoryToken,
    requireRegOfKind,
    ENV_ZETHER_TRANSFER,
    ENV_ZETHER_BURN,
    ENV_ZETHER_INNER_PRODUCT,
    ENV_ZETHER_DISCLOSURE,
    ENV_ZETHER_POOL
} from "../factory/IFactoryToken.sol";
import {ChainEnvCode} from "../factory/ChainEnvCode.sol";
import {SigCheck} from "../common/SigCheck.sol";
import {GovernanceLib} from "../governance/GovernanceLib.sol";
import {GovernanceBits} from "../governance/GovernanceBits.sol";
import {IGovernance} from "../governance/IGovernance.sol";
import {TokenStore} from "../metatx/TokenStore.sol";
import {IMetaTx} from "../metatx/IMetaTx.sol";
import {MtxPipelineLib} from "../metatx/MtxPipelineLib.sol";
import {MetaTxLib} from "../common/MetaTxLib.sol";
import {IUARegistry} from "../ua/IUARegistry.sol";
import {UAKinds} from "../ua/UAKinds.sol";
import {IZetherSecondAuditor} from "./IZetherSecondAuditor.sol";
import {IZetherToken} from "./IZetherToken.sol";
import {IConfidentialToken, IConfidentialWrappedToken} from "../confidential/IConfidentialToken.sol";
import {IZetherVerifier, IZetherBurnVerifier} from "./IZetherVerifier.sol";
import {ZetherTypes} from "./ZetherTypes.sol";
import {SSTORE2} from "../common/SSTORE2.sol";
import {ZetherAuditorLib} from "./ZetherAuditorLib.sol";
import {ZetherPoolStore} from "./pool/ZetherPoolStore.sol";

/// @dev What the Zether env check reads from a transfer / burn verifier besides `IZetherVerifierCommon`.
interface IInnerProductBound {
    function innerProduct() external view returns (address);
}

/// @title The confidential layer of the `*_ZETHER` kinds (CTR-ZTH-0044, CTR-TOK-0024), in the ERC-7201 namespace
///        `scaas.zether`: statements, verifier calls, account updates, roll-over, shield / unshield, disclosure entries.
/// @notice **UNAUDITED.** External library: the token keeps the ERC-20 side (it moves the
///         public units a shield takes into `SHIELD_POOL` and pays out of it what an unshield gives; D19) and the entry points
///         (`ZetherLayer`); the logic runs here by `DELEGATECALL`, so `address(this)` is the token. One implementation
///         for every curve: points are `bytes`, the group operations and the proofs go through the release's verifier
///         immutables. The statement builders are `internal` so that `ZetherStatements` builds the very same bytes from
///         the token's views (CTR-ZTH-0046), all from the explicit parameters (TS-D17): a point's `abi.encode` is its 128
///         bytes, so the statement and the stored record are what the packed payload gave. Byte layout:
///         `docs/contracts/zether.md` §7, §11, §12.
library ZetherLib {
    /// @dev `acc`/`pending` as `bytes` points (`O` when never written); the counters of zether.md §6.
    struct Account {
        bytes accC;
        bytes accD;
        bytes pendC;
        bytes pendD;
        uint64 accSeq;
        uint64 pendingSeq;
        uint64 lastRolledPendingSeq;
        uint64 sendCounter;
        uint64 modeNonce;
        ZetherTypes.RollOverMode mode;
    }

    /// @custom:storage-location erc7201:scaas.zether
    struct ZetherStorage {
        /// @dev Unused since chain-neutral releases (plan T72): the transfer verifier is the clone's env dependency
        ///      `ENV_ZETHER_TRANSFER`, read from its code (`_ver`); kept, the layout is pinned (test/v2/layout/).
        IZetherVerifier verifier;
        /// @dev Both modes share the verifier's slot (the offsets of the fields below are unchanged).
        ZetherTypes.DisclosureMode disclosureMode;
        ZetherTypes.AuditorMode auditorMode;
        /// @dev Bit 32 (set-auditor spec §6, CTR-ZTH-0095): the replacements of the auditor key so far, slot 0 byte 22 (read
        ///      with `auditorMode` by every transfer, no extra storage read).
        uint32 auditorEpoch;
        /// @dev Created with bit 32 (ABS-0008), fixed at `init`; slot 0 byte 26. Disabling the bit later does not clear it.
        bool auditorList;
        uint256 shieldScale;
        uint256 maxShielded;
        uint256 confidentialFee;
        uint256 totalShielded;
        bytes auditorKey;
        bytes32 psid;
        uint256 p;
        mapping(ZetherTypes.UA => Account) acct;
        /// @dev The record `R = salt ‖ B_1 ‖ … ‖ B_M` (BUNDLE, the single format), inline in state.
        mapping(bytes32 => bytes) entries;
        /// @dev Commit-reveal (HASH): the SSTORE2 pointer of `R` (CTR-ZTH-0038, review C0-3: the ciphertext stays in state).
        mapping(bytes32 => EntryPtr) entryPtrs;
        /// @dev Next to every commitment: the sender memo (CTR-ZTH-0050), as given.
        mapping(bytes32 => bytes) memos;
        /// @dev The least per-leg `decoyFee` of a multi-recipient transfer (owner 2026-10-20), immutable.
        uint256 minDecoyFee;
        /// @dev Bit 32's stored proposal (set-auditor spec §5.1, §6): `eta` (0: none), the proposer's role epoch, the
        ///      proposer, the proposed key's `keccak256` (the key is in `AuditorKeyProposed`).
        uint64 auditorEta;
        uint32 auditorProposerRoleEpoch;
        bytes32 auditorProposer;
        bytes32 pendingAuditorKeyHash;
        /// @dev Epoch → the key that epoch used, for every epoch below `auditorEpoch` (written once, at the epoch's end).
        mapping(uint32 => bytes) auditorKeys;
        /// @dev What an audited transfer records of its auditor (ABS-0008; absent: the shared auditor of epoch 0 on a token
        ///      created without bit 32, no reading on one created with it).
        mapping(bytes32 => AuditorMeta) entryAuditorMeta;
        /// @dev Every transfer's origin (PFS-0002) and a taxed payment's record (ZTX-0023), by `entryRef`.
        mapping(bytes32 => EntryRecord) entryRecords;
        /// @dev `(ua, pendingSeq)` → the `entryRef` of the transfer whose leg was that credit (PFS-0001); 0 for a shield's.
        mapping(ZetherTypes.UA => mapping(uint64 => bytes32)) creditRefs;
        /// @dev The token's auditor list by auditor UA (ABS-0003; `ZetherAuditorLib`). An entry is never removed.
        mapping(bytes32 => ListedAuditor) listedAuditors;
        /// @dev The assignments (ABS-0004): a UA's own auditor, a UA's group, a group's auditor; 0 for none.
        mapping(bytes32 => bytes32) uaAuditors;
        mapping(bytes32 => uint32) uaGroups;
        mapping(uint32 => bytes32) groupAuditors;
        /// @dev The list auditor of an audited transfer (ABS-0008); absent for the shared auditor's.
        mapping(bytes32 => bytes32) entryAuditorUA;
        /// @dev `(ua, pendingSeq)` → the shield or wrap-shield that was that credit (PFS-0008); all 0 for any other credit.
        mapping(ZetherTypes.UA => mapping(uint64 => ShieldRecord)) shieldRecords;
        /// @dev A payment with a second auditor C (SAU-0034; `ZetherSecondAuditorLib`), by its `entryRef` or its pool spend's
        ///      nullifier: C's UA (0 for every other entry), the packed meta word, the reference's commitment (unwritten when 0;
        ///      a taxed payment's is in its tax record); and by C the `ref`s of the payments that named it.
        mapping(bytes32 => bytes32) entrySecondAuditor;
        mapping(bytes32 => uint256) entrySecondAuditorMeta;
        mapping(bytes32 => bytes32) entrySecondAuditorPayId;
        mapping(bytes32 => bytes32[]) secondAuditorEntries;
        /// @dev Its stored forms (SAU-0038), which no built reader reads: the record `R2` inline, or its SSTORE2 pointer with the
        ///      sender's memo; a taxed payment's tax record.
        mapping(bytes32 => bytes) secondAuditorRecords;
        mapping(bytes32 => EntryPtr) secondAuditorPtrs;
        mapping(bytes32 => bytes) secondAuditorMemos;
        mapping(bytes32 => SecondAuditorTaxRecord) secondAuditorTaxRecords;
    }

    /// @notice A taxed payment's record with C (SAU-0038): `EntryRecord`'s fields of the tax alone, its origin being the entry's
    ///         `EntryRecord`; `payId` unwritten when 0.
    struct SecondAuditorTaxRecord {
        address envelopes;
        uint8 taxClass;
        uint8 flags;
        bytes32 payId;
    }

    /// @notice One word: where `R` is, and for a taxed payment the versions of the words it was proven against (PFS-0011).
    struct EntryPtr {
        address ptr;
        uint16 termsVersion;
        uint16 minAmtVersion;
        uint16 feeFloorsVersion;
    }

    /// @notice Who paid a shield (PFS-0008): `payer` an address, or `UA_POOL` for a derived UA, which is then `payerUA` (unwritten
    ///         otherwise); the amount in shielded units; the landing's block, 0 for one that does not fit.
    struct ShieldRecord {
        address payer;
        uint56 amount;
        uint40 blockNumber;
        bytes32 payerUA;
    }

    /// @notice A list entry (ABS-0003): on the list while `enabled` from `eta` on; `key` the one its auditor consented with.
    struct ListedAuditor {
        bool enabled;
        uint64 eta;
        bytes key;
    }

    /// @notice One word (ABS-0008): the shared line's epoch, the payment's `auditorCheck`, and whether the auditor was the
    ///         shared one (written on a token created with bit 32 only).
    struct AuditorMeta {
        uint32 epoch;
        uint8 auditorCheck;
        bool shared;
    }

    /// @notice A landed transfer: the counter before the increment and the sender (PFS-0002). A taxed payment's too (ZTX-0023):
    ///         the envelopes' SSTORE2 contract (0 without one), the class (0: not a taxed payment), the flags
    ///         (`ZetherTaxLib.FLAG_*`) and `payId` (unwritten when 0). Never the words the class had.
    struct EntryRecord {
        address envelopes;
        uint8 taxClass;
        uint8 flags;
        uint64 sendCounter;
        bytes32 fromUA;
        bytes32 payId;
    }

    /// @notice A pool deposit's transfer leg (Zether anonymity overview §2, ZAP-0015 (7)): with `on`, the one receiver key
    ///         is `sinkKey` (`H_pool`: no UA, no registry lookup), the `opTag` the pool's of the token's mode, the header
    ///         `(ZTX_V1_DIRECT, statementDigest)`, the decoy floor not applied, no `pending` credited (ZAP-0016).
    struct PoolLeg {
        bool on;
        bytes sinkKey;
        bytes32 statementDigest;
        /// @dev Off: the named auditor and the check flag (ABS-0001). On: unused, 0 (ABS-0009: a pool's copy is the shared
        ///      auditor's).
        bytes32 auditorUA;
        uint8 auditorCheck;
    }

    /// @notice The token's immutables a call needs, and the statement's binding: `(ZTX_V1_DIRECT, 0)` for a direct
    ///         call (a payment with its auditor copy puts `auditorBinding` there, ABS-0011), `(ZTX_V1_RELAYED, binding)`
    ///         inside a merged signed entry or `mtxExecute` (the UA envelope's binding, CTR-ZTH-0051, R35) or
    ///         `executeMetaTransaction` (the address one, CTR-ZTH-0006), `(ZTX_V1_DIRECT, unwrapBinding)` for a direct
    ///         `mtxUnshieldUnwrap`.
    struct Env {
        address registry;
        bytes32 chainUid;
        bytes32 tag;
        bytes32 binding;
        /// @dev The release's burn verifier (CTR-ZTH-0020): the unshield proofs. The transfer verifier is read from the
        ///      clone's code (`_ver`: shield and roll-over use its group operations without an `Env`).
        IZetherBurnVerifier burnVer;
        /// @dev The token's EIP-712 domain: the owner digests (TS-D19) are typed under it.
        bytes32 domainSeparator;
    }

    /// @notice Everything a statement needs besides the explicit parameters and the sender's account: from the token's storage
    ///         (`ctx`) or from its views (`ZetherStatements`).
    struct Ctx {
        IZetherVerifier ver;
        address registry;
        address token;
        bytes32 chainUid;
        bytes32 psid;
        uint256 p;
        uint256 fee;
        uint256 minDecoyFee;
        uint256 maxShielded;
        bytes auditorKey;
        ZetherTypes.AuditorMode auditorMode;
        ZetherTypes.DisclosureMode disclosureMode;
        bytes32 tag;
        bytes32 binding;
        /// @dev `Env.burnVer` (unshield only; `ZetherStatements` leaves it 0).
        IZetherBurnVerifier burnVer;
    }

    /// @notice The sender's part of a statement (points as stored, `O` when unset).
    struct Acct {
        bytes accC;
        bytes accD;
        uint64 accSeq;
        uint64 sendCounter;
    }

    /// @notice A checked statement, before verification.
    struct Prepared {
        ZetherTypes.UA from;
        ZetherTypes.UA beneficiary;
        bytes statement;
        /// @dev The statement's public fee word: the inner fee (when a beneficiary is named), plus `M · decoyFee` on the
        ///      multi-recipient format.
        uint256 fee;
        /// @dev Multi-recipient only: the sender's per-leg `decoyFee`.
        uint256 decoyFee;
        uint64 sendCounter;
        /// @dev The salt (CTR-ZTH-0030, header word 13) and, on commit-reveal, `keccak256(memo)` (CTR-ZTH-0050, header word
        ///      14); both 0 for an unshield.
        bytes16 salt;
        bytes32 memoHash;
        /// @dev `validUntilBlock` (header word 15, review C0-9): checked `block.number <=` it.
        uint256 validUntil;
        ZetherTypes.UA[] to; // multi-recipient only
    }

    /// @notice What a multi-recipient debit moved out of `totalShielded` besides the transfers: `txFee` (the beneficiary's)
    ///         and `decoyFee` for each of `legs`; the layer pays exactly that from `SHIELD_POOL` (as `PqzCore.Paid`).
    struct Paid {
        uint256 txFee;
        uint256 decoyFee;
        ZetherTypes.UA[] legs;
    }

    // keccak256(abi.encode(uint256(keccak256("scaas.zether")) - 1)) & ~bytes32(uint256(0xff))
    bytes32 private constant _STORAGE = 0xd1eef6cbeb7b383e0a92b3cb723053d5c39c76707d89da6b14ff91b83198ce00;

    bytes32 internal constant TAG_DIRECT = keccak256("ZTX_V1_DIRECT");
    bytes32 internal constant TAG_RELAYED = keccak256("ZTX_V1_RELAYED");
    bytes32 internal constant TAG_ENVELOPE = keccak256("SCAAS-ZETHER-ENVELOPE-V1");
    bytes32 internal constant TAG_UA_ENVELOPE = keccak256("SCAAS-ZETHER-UA-ENVELOPE-V1");
    bytes32 internal constant TAG_AUDITOR = keccak256("SCAAS-ZETHER-AUDITOR-V1");
    bytes32 internal constant TAG_UNWRAP = keccak256("SCAAS-ZETHER-UNWRAP-V1");
    bytes32 private constant OP_TRANSFER = keccak256("SCAAS-ZETHER-OP-TRANSFER-V1");
    bytes32 private constant OP_BURN = keccak256("SCAAS-ZETHER-OP-BURN-V1");
    bytes32 private constant OP_MULTI_HASH = keccak256("SCAAS-ZETHER-OP-TRANSFER-MULTI-V1/HASH");
    bytes32 private constant OP_MULTI_BUNDLE = keccak256("SCAAS-ZETHER-OP-TRANSFER-MULTI-V1/BUNDLE");
    bytes32 private constant TAG_ENTRY = keccak256("SCAAS-ZETHER-ENTRY-V1");
    /// @dev The typed owner ops (TS-D19), and the structs of the signed entries' explicit parameters (Appendix X.4).
    bytes32 private constant TH_ROLL_OVER =
        keccak256("ZetherRollOver(bytes32 ua,uint64 accSeq,uint64 expectedPendingSeq,uint64 validUntilBlock)");
    bytes32 private constant TH_SET_MODE =
        keccak256("ZetherSetRollOverMode(bytes32 ua,uint8 mode,uint64 modeNonce,uint64 validUntilBlock)");
    bytes32 internal constant TH_G1 = keccak256("G1(bytes32 x0,bytes32 x1,bytes32 y0,bytes32 y1)");
    bytes32 private constant TH_SINGLE = keccak256(
        "ZetherSingle(uint64 accSeq,uint64 sendCounter,uint256 validUntilBlock,bytes16 salt,bytes32 beneficiaryUA,G1 yFrom,G1 yTo,G1 cOut,G1 dOut,G1 cDeb,G1 cAud)G1(bytes32 x0,bytes32 x1,bytes32 y0,bytes32 y1)"
    );
    bytes32 internal constant TH_LEG =
        keccak256("ZetherLeg(G1 yTo,G1 cOut,G1 cAud,G1 dAud)G1(bytes32 x0,bytes32 x1,bytes32 y0,bytes32 y1)");
    bytes32 private constant TH_MULTI = keccak256(
        "ZetherMulti(uint64 accSeq,uint64 sendCounter,uint256 validUntilBlock,bytes16 salt,bytes32 beneficiaryUA,uint256 decoyFee,G1 yFrom,G1 dOut,G1 cDeb,ZetherLeg[] legs,bytes sealedMemo)G1(bytes32 x0,bytes32 x1,bytes32 y0,bytes32 y1)ZetherLeg(G1 yTo,G1 cOut,G1 cAud,G1 dAud)"
    );
    bytes32 private constant TH_BURN = keccak256(
        "ZetherBurn(uint64 accSeq,uint64 sendCounter,uint256 validUntilBlock,bytes32 beneficiaryUA,G1 yFrom)G1(bytes32 x0,bytes32 x1,bytes32 y0,bytes32 y1)"
    );
    bytes32 private constant TH_UNWRAP =
        keccak256("Unwrap(address underlying,bytes32 recipient,uint256 amount,uint256 minOut)");
    /// @dev The typehashes of the signed entries whose builders live here (CTR-ZTH-0094; moved from `ZetherLayer`, unchanged);
    ///      the address forms' (`ZetherTransfer…`, `ZetherUnshield`) are in legacy/ua-mtx-merge/ (R35).
    bytes32 private constant UA_TRANSFER_SINGLE_TYPEHASH = keccak256(
        "UAZetherTransferSingle(bytes32 from,ZetherSingle args,bytes32 auditorUA,uint8 auditorCheck,bytes proof,uint256 batch,uint256 nonce,uint256 validUntil,uint32 mode,address relayer,uint256 fee,address feeRecipient)G1(bytes32 x0,bytes32 x1,bytes32 y0,bytes32 y1)ZetherSingle(uint64 accSeq,uint64 sendCounter,uint256 validUntilBlock,bytes16 salt,bytes32 beneficiaryUA,G1 yFrom,G1 yTo,G1 cOut,G1 dOut,G1 cDeb,G1 cAud)"
    );
    bytes32 private constant UA_TRANSFER_TYPEHASH = keccak256(
        "UAZetherTransfer(bytes32 from,ZetherMulti args,bytes32 auditorUA,uint8 auditorCheck,bytes proof,uint256 batch,uint256 nonce,uint256 validUntil,uint32 mode,address relayer,uint256 fee,address feeRecipient)G1(bytes32 x0,bytes32 x1,bytes32 y0,bytes32 y1)ZetherLeg(G1 yTo,G1 cOut,G1 cAud,G1 dAud)ZetherMulti(uint64 accSeq,uint64 sendCounter,uint256 validUntilBlock,bytes16 salt,bytes32 beneficiaryUA,uint256 decoyFee,G1 yFrom,G1 dOut,G1 cDeb,ZetherLeg[] legs,bytes sealedMemo)"
    );
    bytes32 private constant UA_TRANSFER_COMPACT_TYPEHASH = keccak256(
        "UAZetherTransferCompact(bytes32 from,ZetherMulti args,bytes32 auditorUA,uint8 auditorCheck,bytes proof,uint256 batch,uint256 nonce,uint256 validUntil,uint32 mode,address relayer,uint256 fee,address feeRecipient)G1(bytes32 x0,bytes32 x1,bytes32 y0,bytes32 y1)ZetherLeg(G1 yTo,G1 cOut,G1 cAud,G1 dAud)ZetherMulti(uint64 accSeq,uint64 sendCounter,uint256 validUntilBlock,bytes16 salt,bytes32 beneficiaryUA,uint256 decoyFee,G1 yFrom,G1 dOut,G1 cDeb,ZetherLeg[] legs,bytes sealedMemo)"
    );
    bytes32 private constant UA_UNSHIELD_TYPEHASH = keccak256(
        "UAZetherUnshield(bytes32 from,ZetherBurn args,uint256 amount,bytes32 recipient,bytes proof,uint256 batch,uint256 nonce,uint256 validUntil,uint32 mode,address relayer,uint256 fee,address feeRecipient)G1(bytes32 x0,bytes32 x1,bytes32 y0,bytes32 y1)ZetherBurn(uint64 accSeq,uint64 sendCounter,uint256 validUntilBlock,bytes32 beneficiaryUA,G1 yFrom)"
    );
    /// @dev The `Env` a forwarded call carries after the token's own arguments (CTR-ZTH-0094, `ZetherLayer._lib`): six words.
    uint256 private constant ENV_BYTES = 192;
    /// @dev The statement format's maximum, not a gas bound: under EIP-7825's 2^24 regular gas only `M` ≤ 6–8 (by form)
    ///      executes (zether.md §19); the chain refuses the rest, and the prover takes what its caller's cap admits.
    uint256 private constant MAX_RECIPIENTS = 16;
    uint256 private constant MAX_TOTAL_SHIELDED = 1 << 54;
    /// @dev `2^n_v` (n_v = 64, CTR-ZTH-0018): the bound of `confidentialFee`.
    uint256 internal constant VALUE_BOUND = 1 << 64;

    function $() internal pure returns (ZetherStorage storage s) {
        assembly ("memory-safe") { s.slot := _STORAGE }
    }

    // ------------------------------------------------------------------ init

    /// @notice The Zether kinds' checks of an instance env (CTR-ZTH-0020; the constructor's before chain-neutral releases, now
    ///         `validateEnv`, which the factory calls once per release and chain): four deps (`ENV_ZETHER_*`), or five with
    ///         the pool's verifier set at `ENV_ZETHER_POOL`, with code (ZAP-0009; zether-pool L2 Task 13), never Hedera,
    ///         a registry with code; the two verifiers and the disclosure with code, of one proof system, the inner-product
    ///         verifier fixed inside both, and each verifier in its role (review 5g-Z2 P2-2): two addresses, the transfer
    ///         verifier answers `ringSize()` and the burn verifier does not (a swapped or duplicated pair would accept shields
    ///         and lock them).
    function validateEnv(address[] calldata d, bool hedera, address registry) public view {
        if ((d.length != 4 && d.length != 5) || hedera || !SigCheck.isContract(registry)) {
            revert IZetherToken.BadInit(); // never on Hedera
        }
        if (d.length == 5 && !SigCheck.isContract(d[ENV_ZETHER_POOL])) revert IZetherToken.BadInit();
        IZetherVerifier t = IZetherVerifier(d[ENV_ZETHER_TRANSFER]);
        IZetherBurnVerifier b = IZetherBurnVerifier(d[ENV_ZETHER_BURN]);
        address ip = d[ENV_ZETHER_INNER_PRODUCT];
        if (
            !SigCheck.isContract(address(t)) || !SigCheck.isContract(address(b))
                || !SigCheck.isContract(d[ENV_ZETHER_DISCLOSURE]) || t.proofSystemId() != b.proofSystemId()
                || ip == address(0) || IInnerProductBound(address(t)).innerProduct() != ip
                || IInnerProductBound(address(b)).innerProduct() != ip || address(t) == address(b)
                || !_answers(address(t), IZetherVerifier.ringSize.selector)
                || _answers(address(b), IZetherVerifier.ringSize.selector)
        ) {
            revert IZetherToken.BadInit();
        }
    }

    /// @dev `target` answers `sel()` with one word. The call gets exactly `_PROBE_GAS` (the gas floor of
    ///      `OpenFactory._supports` first) and a failed call that used all of it reverts `BadInit`: a starved or costly
    ///      answer never reads as "does not answer", so the negative probe of the burn verifier fails closed too (spec 3r
    ///      §5.6 N3; Fable 3r3s3t P3-9).
    function _answers(address target, bytes4 sel) internal view returns (bool) {
        uint256 g = gasleft();
        if (g < _PROBE_GAS * 64 / 63 + _PROBE_GAS_MARGIN) revert IZetherToken.BadInit();
        (bool ok, bytes memory r) = target.staticcall{gas: _PROBE_GAS}(abi.encodeWithSelector(sel));
        if (!ok && g - gasleft() >= _PROBE_GAS) revert IZetherToken.BadInit();
        return ok && r.length == 32;
    }

    /// @dev The probe's cap and margin, `OpenFactory`'s (`_PROBE_GAS`, `_PROBE_GAS_MARGIN`).
    uint256 private constant _PROBE_GAS = 30_000;
    uint256 private constant _PROBE_GAS_MARGIN = 5_000;

    /// @dev The transfer verifier: the clone's env dependency `ENV_ZETHER_TRANSFER` (its code, under the token's
    ///      `DELEGATECALL`; chain-neutral spec §2.2: the copy into storage at `init` is dropped).
    function _ver() internal view returns (IZetherVerifier) {
        return IZetherVerifier(ChainEnvCode.dep(ENV_ZETHER_TRANSFER));
    }

    /// @notice The kind's `_init` (every chain, CTR-ZTH-0002 superseded 2026-10-31): `v` the release's transfer verifier (CTR-ZTH-0020, running
    ///         on this chain: `VerifierUnsupportedOnThisChain`), scale, cap `≤ 2^54`, inner fee `< 2^64` and `< cap`,
    ///         `minDecoyFee < 2^64` with `confidentialFee + 16 · minDecoyFee` `< 2^64` and `< cap` (16 legs at most; no
    ///         chain-level floor, owner 2026-10-20),
    ///         auditor key empty or a valid point `≠ O` of the verifier's curve; `cap · scale` must not overflow;
    ///         `disclosureMode` BUNDLE or COMPACT (CTR-ZTH-0048), `auditorMode` NONE without a key, FULL or OPTIONAL with
    ///         one (CTR-ZTH-0049).
    function init(IFactoryToken.ConfidentialConfig memory c, IZetherVerifier v) public {
        // group 3f (PQZ verifier mode spec §3, §9): the PQZ verifier fields are another kind's (Zether ≠ PQZ); group 3h (pqz-proof-path
        // spec §4.1, C8): `proofStore` too, in the same check (no Zether body moves); round 3t (CTR-PQZ-0036): the verifier fee
        // and its cap too
        if (
            c.pqzVerifyMode != 0 || c.pqzVerifierUA != 0 || c.pqzVerifierFixed || c.proofStore != 0
                || c.verifierFee != 0 || c.verifierFeeMax != 0 || c.pqzOwnKey || c.pqzOpening || c.pqzProofCarry != 0
        ) {
            revert IFactoryToken.ConfigFieldForOtherKind(4);
        }
        // the release's verifier must run here (an absent precompile answers success with empty output; moved from the
        // factory's creation gate, plan 5g-Z2)
        (bool ok, bytes memory r) = address(v).staticcall(abi.encodeCall(v.isSupportedOnThisChain, ()));
        if (!ok || r.length != 32 || abi.decode(r, (uint256)) != 1) {
            string memory curve;
            try v.curveName() returns (string memory n) { // keep the typed error (review M-1)
                curve = n;
            } catch {}
            revert IZetherToken.VerifierUnsupportedOnThisChain(address(v), curve);
        }
        uint256 p = v.g1EncodedBytes();
        bytes memory aud = c.auditorKey;
        if (
            c.shieldScale == 0 || c.maxShielded == 0 || c.maxShielded > MAX_TOTAL_SHIELDED
                || c.confidentialFee >= VALUE_BOUND || c.confidentialFee >= c.maxShielded
                || c.minDecoyFee >= VALUE_BOUND || c.confidentialFee + MAX_RECIPIENTS * c.minDecoyFee >= VALUE_BOUND
                || c.confidentialFee + MAX_RECIPIENTS * c.minDecoyFee >= c.maxShielded
                || (aud.length != 0 && (aud.length != p || !v.isValidPoint(aud) || _isO(aud)))
        ) {
            revert IZetherToken.BadInit();
        }
        if (c.maxShielded > type(uint256).max / c.shieldScale) revert IZetherToken.BadInit();
        if (c.disclosureMode > uint8(ZetherTypes.DisclosureMode.COMPACT)) {
            revert IZetherToken.BadDisclosureMode(c.disclosureMode);
        }
        if (
            c.auditorMode > uint8(ZetherTypes.AuditorMode.OPTIONAL)
                || (aud.length == 0) != (c.auditorMode == uint8(ZetherTypes.AuditorMode.NONE))
        ) {
            revert IZetherToken.BadAuditorMode(c.auditorMode);
        }
        auditorBitAtInit(c.auditorMode);
        ZetherStorage storage s = $();
        s.disclosureMode = ZetherTypes.DisclosureMode(c.disclosureMode);
        s.auditorMode = ZetherTypes.AuditorMode(c.auditorMode);
        s.auditorList = GovernanceLib.$().features >> GovernanceBits.AUDITOR & 1 != 0;
        s.shieldScale = c.shieldScale;
        s.maxShielded = c.maxShielded;
        s.confidentialFee = c.confidentialFee;
        s.minDecoyFee = c.minDecoyFee;
        s.auditorKey = aud;
        s.psid = v.proofSystemId();
        s.p = p;
        // the pool's part follows in the token's module A (`ZetherLayer._initPool`): it reads the kind, `maxShielded` and the
        // auditor mode written above
    }

    /// @notice CTR-GOV-0031, after `GovernanceLib.init` wrote `features` and `admin`: bit 32 needs an auditor (a NONE token never
    ///         gains one: `BadAuditorMode(0)`) and an admin (its holders have no `Roles` seat: `FeatureNeedsAdmin(32)`). The PQZ
    ///         kinds' `PqzStateLib.init` makes the same check.
    function auditorBitAtInit(uint8 auditorMode) internal view {
        GovernanceLib.GovernanceStorage storage g = GovernanceLib.$();
        if (g.features >> GovernanceBits.AUDITOR & 1 == 0) return;
        if (auditorMode == uint8(ZetherTypes.AuditorMode.NONE)) revert IZetherToken.BadAuditorMode(auditorMode);
        if (g.admin == 0) revert IGovernance.FeatureNeedsAdmin(GovernanceBits.AUDITOR);
    }

    /// @notice `NormalZetherToken`'s init from the factory's raw `initArgs`, part 1 (CTR-ZTH-0094, size lever 1 as
    ///         `ZetherWrappedLib.init`): `legs`, `rate` and `maxSupply` must be empty, `reg` too on a plain kind, the metadata
    ///         and the token's `kind` are written; returns what the token hands `GovernanceLib.init`, so this library holds no
    ///         DELEGATECALL (`LinkClosure`).
    function initNormal(bytes calldata initArgs, uint8 kind)
        public
        returns (
            uint256 features,
            uint256 lockedFeatures,
            bytes32 admin,
            uint64 grantDelay,
            address rescueTo,
            GovernanceLib.Roles memory roles
        )
    {
        IFactoryToken.TokenConfig memory cfg = abi.decode(initArgs, (IFactoryToken.TokenConfig));
        if (cfg.legs.length != 0) revert IFactoryToken.ConfigFieldForOtherKind(2);
        if (cfg.maxSupply != 0 || cfg.maxWrapSupply != 0) revert IFactoryToken.ConfigFieldForOtherKind(5);
        if (cfg.rate.rateDelay != 0 || cfg.rate.maxRateStepBps != 0) revert IFactoryToken.ConfigFieldForOtherKind(3);
        requireRegOfKind(kind, cfg.reg);
        TokenStore.TokenStorage storage t = TokenStore.$();
        t.name = cfg.name;
        t.symbol = cfg.symbol;
        t.decimals = cfg.decimals;
        t.kind = kind;
        return (cfg.features, cfg.lockedFeatures, cfg.admin, cfg.grantDelay, cfg.rescueTo, cfg.roles);
    }

    /// @notice Part 2, after the token's `GovernanceLib.init`: `init` of `conf`; returns the initial mint the token makes.
    function initNormalConf(bytes calldata initArgs, IZetherVerifier v)
        public
        returns (address holder, uint256 supply)
    {
        IFactoryToken.TokenConfig memory cfg = abi.decode(initArgs, (IFactoryToken.TokenConfig));
        init(cfg.conf, v);
        return (cfg.initialHolder, cfg.initialSupply);
    }

    /// @notice `mtxSelectors()` of `NormalZetherToken` (CTR-MTX-0019, CTR-ZTH-0034): `cancelNonce` (base), `burn(uint256)`
    ///         `AMOUNT(0)`, then the Zether ops, each `ABSOLUTE`.
    function normalSelectors() public pure returns (bytes4[] memory s, uint8[] memory c, uint8[] memory a) {
        uint8 abs = MtxPipelineLib.FEE_CLASS_ABSOLUTE;
        s = new bytes4[](12);
        c = new uint8[](12);
        a = new uint8[](12);
        (s[0], c[0]) = (IMetaTx.cancelNonce.selector, abs);
        (s[1], c[1]) = (bytes4(keccak256("burn(uint256)")), MtxPipelineLib.FEE_CLASS_AMOUNT);
        (s[2], c[2]) = (IConfidentialToken.mtxShield.selector, abs);
        (s[3], c[3]) = (IZetherToken.mtxConfidentialTransfer.selector, abs);
        (s[4], c[4]) = (IZetherToken.mtxConfidentialTransferCompact.selector, abs);
        (s[5], c[5]) = (IZetherToken.mtxConfidentialTransferSingle.selector, abs);
        (s[6], c[6]) = (IZetherToken.mtxUnshield.selector, abs);
        (s[7], c[7]) = (IZetherToken.mtxRollOver.selector, abs);
        (s[8], c[8]) = (IZetherToken.mtxRollOverBatch.selector, abs);
        (s[9], c[9]) = (IZetherToken.mtxRollOverSigned.selector, abs);
        (s[10], c[10]) = (IZetherToken.mtxSetRollOverMode.selector, abs);
        (s[11], c[11]) = (IZetherSecondAuditor.mtxConfidentialTransferSecondAuditor.selector, abs);
    }

    // ------------------------------------------------------------------ shield

    /// @notice `pending[ua] += [amount]G` and `totalShielded += amount` within the cap. The token takes the public units
    ///         (`mtxShield`) or the underlying (`mtxWrapShield`) of `from` (its `_msgSender()`); the minter never mints
    ///         shielded value.
    function shield(ZetherTypes.UA ua, uint256 amount, address registry, bytes32 payer) public {
        ZetherStorage storage s = $();
        if (!registeredOn(registry, ua)) revert IZetherToken.AccountNotRegistered(ua);
        uint256 room = s.maxShielded - s.totalShielded;
        if (amount == 0 || amount > room) revert IZetherToken.AmountOutOfRange(amount, room);
        s.totalShielded += amount;
        _credit(s, ua, _ver().g1MulBase(amount), "");
        uint64 seq = s.acct[ua].pendingSeq;
        address from = _shieldRecord(s.shieldRecords[ua][seq], payer, amount);
        emit IConfidentialToken.Shielded(ZetherTypes.UA.unwrap(ua), from, amount, seq);
    }

    /// @dev PFS-0008; returns the payer as an address, `UA_POOL` for a derived UA. `amount ≤ maxShielded ≤ 2^54`.
    function _shieldRecord(ShieldRecord storage r, bytes32 payer, uint256 amount) private returns (address from) {
        from = MetaTxLib.seen(payer);
        if (from == MetaTxLib.UA_POOL) r.payerUA = payer;
        uint256 landed = block.number <= type(uint40).max ? block.number : 0;
        uint256 word = uint256(uint160(from)) | (amount << 160) | (landed << 216);
        assembly ("memory-safe") {
            sstore(r.slot, word) // the three fields by one write
        }
    }

    // ------------------------------------------------------------------ transfer

    /// @notice The single-recipient format (BUNDLE tokens only): checks, the proof (the only authority), then
    ///         `acc_f −= (C_deb + [fee]G, D_out)`, `pend_t += (C_out, D_out)`, `totalShielded -= fee` (the fee is paid in public units by the layer), `sendCounter_f++`;
    ///         the record `salt ‖ B` stored in full.
    ///         Forwarded (CTR-ZTH-0094): the arguments of `mtxConfidentialTransferSingle` as the token got them, then its
    ///         `Env`.
    function transferSingle(
        IZetherToken.ZetherSingle calldata t,
        bytes32 auditorUA,
        uint8 auditorCheck,
        bytes calldata proof
    ) public returns (bytes32, uint256) {
        (Ctx memory c, Prepared memory pp) = _prepareSingle(t, auditorUA, auditorCheck, envTail());
        _check(c, pp, proof, OP_TRANSFER);
        return (_settleSingle(c, pp, t, auditorUA, auditorCheck), pp.fee);
    }

    function _prepareSingle(IZetherToken.ZetherSingle calldata t, bytes32 auditorUA, uint8 auditorCheck, Env memory e)
        private
        view
        returns (Ctx memory c, Prepared memory pp)
    {
        ZetherStorage storage s = $();
        c = ctx(s, e);
        ZetherTypes.UA from = uaOf(t.yFrom);
        ZetherAuditorLib.select(s, c, auditorUA);
        if (auditorUA != 0) {
            if (auditorCheck == ZetherAuditorLib.CHECK_SENDER) ZetherAuditorLib.requireAssigned(s, auditorUA, from);
            if (auditorCheck == ZetherAuditorLib.CHECK_RECIPIENT) {
                ZetherAuditorLib.requireAssigned(s, auditorUA, uaOf(t.yTo));
            }
        }
        pp = prepareSingle(c, acct(s.acct[from], c.p), t, auditorUA, auditorCheck);
    }

    function _settleSingle(
        Ctx memory c,
        Prepared memory pp,
        IZetherToken.ZetherSingle calldata t,
        bytes32 auditorUA,
        uint8 auditorCheck
    ) private returns (bytes32 entryRef) {
        ZetherStorage storage s = $();
        ZetherTypes.UA to = uaOf(t.yTo);
        bytes memory dOut = abi.encode(t.dOut);
        _debit(c, s.acct[pp.from], abi.encode(t.cDeb), dOut, pp.fee);
        entryRef = _sent(s, c, pp);
        _origin(s, entryRef, pp);
        _creditRef(s, to, abi.encode(t.cOut), dOut, entryRef);
        _payFee(s, pp);
        s.entries[entryRef] = bytes.concat(pp.salt, abi.encode(t.yTo, t.cOut, t.dOut, t.cAud));
        _auditorEntry(s, entryRef, abi.encode(t.cAud), auditorUA, auditorCheck);
        emit IConfidentialToken.ConfidentialTransfer(
            entryRef,
            ZetherTypes.UA.unwrap(pp.from),
            ZetherTypes.UA.unwrap(to),
            ZetherTypes.UA.unwrap(pp.beneficiary),
            pp.fee,
            pp.sendCounter,
            address(0)
        );
    }

    /// @notice `M` recipients, one proof (CTR-ZTH-0037/0038): `acc_f −= (C_deb + [fee]G, D_out)` with `fee = txFee + M ·
    ///         decoyFee`, every `pend_tj += (C_out_j, D_out)`, `totalShielded -= fee`, `sendCounter_f++` once; the record by
    ///         `mode` (the stored form, CTR-ZTH-0038), which a `COMPACT` token allows only as HASH. Returns `Paid`: `txFee`
    ///         to the beneficiary and `decoyFee` to each leg, decoys included (owner 2026-10-20). Forwarded (CTR-ZTH-0094):
    ///         the arguments of `mtxConfidentialTransfer` / `…Compact` as the token got them, then `abi.encode(mode, Env)`.
    function transferMulti(
        IZetherToken.ZetherMulti calldata t,
        bytes32 auditorUA,
        uint8 auditorCheck,
        bytes calldata proof
    ) public returns (bytes32, Paid memory) {
        (ZetherTypes.TransferMode mode, Env memory e) =
            abi.decode(msg.data[msg.data.length - 32 - ENV_BYTES:], (ZetherTypes.TransferMode, Env));
        return transferMultiWith(t, proof, mode, e, PoolLeg(false, "", 0, auditorUA, auditorCheck));
    }

    /// @notice The pool's hidden deposit (ZAP-0015 (7), ZAP-0016): `transferMultiWith` with the pool leg on, its key the
    ///         token's sink `H_pool` (`ZetherPoolStore.sinkKey`) and its binding the deposit's statement digest. Forwarded
    ///         (CTR-ZTH-0094) from module O: `mtxPoolDepositHidden`'s arguments as the token got them (`t` and the transfer
    ///         proof its first two), then `abi.encode(mode, Env, statementDigest)`. Declared, no fallback (ARCH-POS-0029).
    function transferPool(IZetherToken.ZetherMulti calldata t, bytes calldata proof)
        public
        returns (bytes32, Paid memory)
    {
        (ZetherTypes.TransferMode mode, Env memory e, bytes32 digest) =
            abi.decode(msg.data[msg.data.length - 64 - ENV_BYTES:], (ZetherTypes.TransferMode, Env, bytes32));
        return transferMultiWith(t, proof, mode, e, PoolLeg(true, ZetherPoolStore.$().sinkKey, digest, 0, 0));
    }

    /// @notice The multi-recipient transfer with its pool leg (`PoolLeg`): off for both transfer entries, on for the pool
    ///         deposit (ZAP-0015 (7), ZAP-0016: the credit stays in `R` only, no `pending` moves).
    function transferMultiWith(
        IZetherToken.ZetherMulti calldata t,
        bytes calldata proof,
        ZetherTypes.TransferMode mode,
        Env memory e,
        PoolLeg memory leg
    ) internal returns (bytes32, Paid memory) {
        (Ctx memory c, Prepared memory pp) = _prepareMulti(t, mode, e, leg);
        _check(c, pp, proof, OP_MULTI_HASH);
        return (_settleMulti(c, pp, t, mode, leg), Paid(pp.fee - pp.to.length * pp.decoyFee, pp.decoyFee, pp.to));
    }

    function _prepareMulti(
        IZetherToken.ZetherMulti calldata t,
        ZetherTypes.TransferMode mode,
        Env memory e,
        PoolLeg memory leg
    ) private view returns (Ctx memory c, Prepared memory pp) {
        ZetherStorage storage s = $();
        c = ctx(s, e);
        ZetherTypes.UA from = multiFrom(t);
        ZetherAuditorLib.select(s, c, leg.auditorUA);
        if (leg.auditorUA != 0) {
            if (leg.auditorCheck == ZetherAuditorLib.CHECK_SENDER) {
                ZetherAuditorLib.requireAssigned(s, leg.auditorUA, from);
            }
            if (leg.auditorCheck == ZetherAuditorLib.CHECK_RECIPIENT) {
                for (uint256 j; j < t.legs.length; ++j) {
                    ZetherAuditorLib.requireAssigned(s, leg.auditorUA, uaOf(t.legs[j].yTo));
                }
            }
        }
        pp = prepareMulti(c, acct(s.acct[from], c.p), t, mode, leg);
    }

    function _settleMulti(
        Ctx memory c,
        Prepared memory pp,
        IZetherToken.ZetherMulti calldata t,
        ZetherTypes.TransferMode mode,
        PoolLeg memory leg
    ) private returns (bytes32 entryRef) {
        ZetherStorage storage s = $();
        bytes memory dOut = abi.encode(t.dOut);
        _debit(c, s.acct[pp.from], abi.encode(t.cDeb), dOut, pp.fee);
        entryRef = _sent(s, c, pp);
        // a pool's hidden deposit credits nobody: no origin, no index (PFS-0002)
        if (!leg.on) {
            _origin(s, entryRef, pp);
            _creditLegs(s, pp.to, t.legs, dOut, entryRef);
        }
        _payFee(s, pp);
        _storeRecord(s, entryRef, t, pp, dOut, mode);
        _auditorEntry(s, entryRef, abi.encode(t.legs[0].cAud), leg.auditorUA, leg.auditorCheck);
        ZetherTypes.UA[] memory to = pp.to;
        bytes32[] memory rec;
        assembly ("memory-safe") { rec := to } // `UA` is `bytes32`: the same memory array
        emit IConfidentialToken.ConfidentialTransferMulti(
            entryRef,
            ZetherTypes.UA.unwrap(pp.from),
            ZetherTypes.UA.unwrap(pp.beneficiary),
            pp.fee,
            pp.sendCounter,
            rec,
            uint8(mode),
            address(0)
        );
    }

    /// @dev Every `pend_tj += (C_out_j, D_out)`, decoys included.
    function _creditLegs(
        ZetherStorage storage s,
        ZetherTypes.UA[] memory to,
        IZetherToken.ZetherLeg[] calldata legs,
        bytes memory dOut,
        bytes32 entryRef
    ) internal {
        for (uint256 j; j < to.length; ++j) {
            _creditRef(s, to[j], abi.encode(legs[j].cOut), dOut, entryRef);
        }
    }

    // ------------------------------------------------------------------ unshield

    /// @notice The unshield statement (zether.md §8.2, built name `burn`): checks, the proof (the only authority), then
    ///         `acc_f.C −= [amount + fee]G`, `totalShielded -= fee` (the fee is paid in public units by the layer), `sendCounter_f++`, `totalShielded −= amount`. The token
    ///         then pays `amount · shieldScale` public-equivalent units to `recipient` (a padded address or a derived UA,
    ///         CTR-ZTH-0051: the statement's recipient word either way) from the pool or a leg's underlying. Forwarded
    ///         (CTR-ZTH-0094): the arguments of `mtxUnshield` as the token got them, then its `Env`.
    function unshield(IZetherToken.ZetherBurn calldata b, uint256 amount, bytes32 recipient, bytes calldata proof)
        public
        returns (uint256)
    {
        return unshieldWith(b, proof, amount, recipient, envTail());
    }

    /// @dev The unshield itself; `ZetherWrappedLib.unshieldUnwrap` runs it too (inlined there: no DELEGATECALL).
    function unshieldWith(
        IZetherToken.ZetherBurn calldata b,
        bytes calldata proof,
        uint256 amount,
        bytes32 recipient,
        Env memory e
    ) internal returns (uint256) {
        (Ctx memory c, Prepared memory pp) = _prepareUnshield(b, amount, recipient, e);
        _check(c, pp, proof, OP_BURN);
        ZetherStorage storage s = $();
        Account storage a = s.acct[pp.from];
        a.accC = c.ver.g1Sub(_pt(a.accC, c.p), c.ver.g1MulBase(amount + pp.fee));
        _sent(s, c, pp);
        s.totalShielded -= amount;
        _payFee(s, pp);
        emit IConfidentialToken.Unshielded(ZetherTypes.UA.unwrap(pp.from), amount, recipient, address(0));
        return pp.fee;
    }

    function _prepareUnshield(IZetherToken.ZetherBurn calldata b, uint256 amount, bytes32 recipient, Env memory e)
        private
        view
        returns (Ctx memory c, Prepared memory pp)
    {
        ZetherStorage storage s = $();
        c = ctx(s, e);
        pp = prepareUnshield(c, acct(s.acct[uaOf(b.yFrom)], c.p), b, amount, recipient);
    }

    // ------------------------------------------------------------------ roll-over (zether.md §6)

    /// @notice `PUBLIC` accounts only; a silent no-op without a new credit (anti-DoS).
    function rollOver(ZetherTypes.UA ua) public {
        ZetherStorage storage s = $();
        if (s.acct[ua].mode == ZetherTypes.RollOverMode.OWNER_ONLY) revert IZetherToken.RollOverOwnerOnly(ua);
        _rollOver(s, ua);
    }

    /// @notice Skips `OWNER_ONLY` items, never reverts the batch for them.
    function rollOverBatch(ZetherTypes.UA[] calldata uas) public {
        ZetherStorage storage s = $();
        for (uint256 i; i < uas.length; ++i) {
            if (s.acct[uas[i]].mode == ZetherTypes.RollOverMode.PUBLIC) _rollOver(s, uas[i]);
        }
    }

    /// @notice CTR-ZTH-0016/0017: `lastRolledPendingSeq < expectedPendingSeq ≤ pendingSeq`, signed by the account (a Schnorr
    ///         by `x` through `registry.requireAuthorized` under `zether-owner`, UA-6 U9) over the typed `ZetherRollOver`
    ///         in the token's domain (TS-D19), with `accSeq`.
    function rollOverSigned(
        ZetherTypes.UA ua,
        uint64 expectedPendingSeq,
        uint64 validUntilBlock,
        IUARegistry.UASig calldata sig,
        Env memory e
    ) public {
        if (block.number > validUntilBlock) {
            revert IZetherToken.RollOverExpired(validUntilBlock);
        }
        if (!registeredOn(e.registry, ua)) revert IZetherToken.AccountNotRegistered(ua); // Zether UA only (2026-10-20)
        ZetherStorage storage s = $();
        Account storage a = s.acct[ua];
        if (a.pendingSeq < expectedPendingSeq || expectedPendingSeq <= a.lastRolledPendingSeq) {
            revert IZetherToken.PendingSeqMismatch(expectedPendingSeq, a.pendingSeq);
        }
        bytes32 digest = MessageHashUtils.toTypedDataHash(
            e.domainSeparator, keccak256(abi.encode(TH_ROLL_OVER, ua, a.accSeq, expectedPendingSeq, validUntilBlock))
        );
        _requireOwner(e, ua, digest, sig);
        _rollOver(s, ua);
    }

    /// @notice The typed `ZetherSetRollOverMode` in the token's domain (TS-D19), with `modeNonce` (no replay).
    function setRollOverMode(
        ZetherTypes.UA ua,
        ZetherTypes.RollOverMode mode,
        uint64 validUntilBlock,
        IUARegistry.UASig calldata sig,
        Env memory e
    ) public {
        if (block.number > validUntilBlock) {
            revert IZetherToken.RollOverExpired(validUntilBlock);
        }
        if (!registeredOn(e.registry, ua)) revert IZetherToken.AccountNotRegistered(ua); // Zether UA only (2026-10-20)
        Account storage a = $().acct[ua];
        bytes32 digest = MessageHashUtils.toTypedDataHash(
            e.domainSeparator, keccak256(abi.encode(TH_SET_MODE, ua, uint8(mode), a.modeNonce, validUntilBlock))
        );
        _requireOwner(e, ua, digest, sig);
        a.mode = mode;
        a.modeNonce += 1;
        emit IZetherToken.RollOverModeChanged(ua, mode);
    }

    // ------------------------------------------------------------------ signed entries (TS-D14, TS-D16, CTR-ZTH-0094)

    /// @notice What a signed `mtxConfidentialTransfer…` entry signs and runs, from its own arguments as the token got them
    ///         (`ZetherLayer._namedZUA`): the typehash, the words its struct hashes (TS-D17: `args` and `proof` by hash)
    ///         and the op's call. The tail word picks the compact form.
    function uaMultiCall(
        MetaTxLib.UAEnvelope calldata,
        IZetherToken.ZetherMulti calldata t,
        bytes32 auditorUA,
        uint8 auditorCheck,
        bytes calldata proof,
        IUARegistry.UASig calldata
    ) public pure returns (bytes32, bytes memory, bytes memory) {
        bool compact = _compactTail();
        return (
            compact ? UA_TRANSFER_COMPACT_TYPEHASH : UA_TRANSFER_TYPEHASH,
            abi.encode(hashMulti(t), auditorUA, auditorCheck, keccak256(proof)),
            _multiOp(compact, t, auditorUA, auditorCheck, proof)
        );
    }

    function uaSingleCall(
        MetaTxLib.UAEnvelope calldata,
        IZetherToken.ZetherSingle calldata t,
        bytes32 auditorUA,
        uint8 auditorCheck,
        bytes calldata proof,
        IUARegistry.UASig calldata
    ) public pure returns (bytes32, bytes memory, bytes memory) {
        return (
            UA_TRANSFER_SINGLE_TYPEHASH,
            abi.encode(hashSingle(t), auditorUA, auditorCheck, keccak256(proof)),
            abi.encodeCall(IZetherToken.mtxConfidentialTransferSingle, (t, auditorUA, auditorCheck, proof))
        );
    }

    /// @notice The signed `mtxUnshield`: `amount` and `recipient` flat in the struct, as in the op.
    function uaUnshieldCall(
        MetaTxLib.UAEnvelope calldata,
        IZetherToken.ZetherBurn calldata b,
        uint256 amount,
        bytes32 recipient,
        bytes calldata proof,
        IUARegistry.UASig calldata
    ) public pure returns (bytes32, bytes memory, bytes memory) {
        return (
            UA_UNSHIELD_TYPEHASH,
            abi.encode(hashBurn(b), amount, recipient, keccak256(proof)),
            abi.encodeCall(IZetherToken.mtxUnshield, (b, amount, recipient, proof))
        );
    }

    function _multiOp(
        bool compact,
        IZetherToken.ZetherMulti calldata t,
        bytes32 auditorUA,
        uint8 auditorCheck,
        bytes calldata proof
    ) private pure returns (bytes memory) {
        return abi.encodeWithSelector(
            compact
                ? IZetherToken.mtxConfidentialTransferCompact.selector
                : IZetherToken.mtxConfidentialTransfer.selector,
            t,
            auditorUA,
            auditorCheck,
            proof
        );
    }

    /// @dev The last word of a forwarded call: the token's `bool` (`ZetherLayer._namedZUA`).
    function _compactTail() private pure returns (bool) {
        return abi.decode(msg.data[msg.data.length - 32:], (bool));
    }

    /// @notice The `Env` a forwarded call carries last (`ZetherLayer._lib`).
    function envTail() internal pure returns (Env memory) {
        return abi.decode(msg.data[msg.data.length - ENV_BYTES:], (Env));
    }

    // ------------------------------------------------------------------ EIP-712 hashes of the explicit parameters (TS-D17)

    function hashSingle(IZetherToken.ZetherSingle calldata t) internal pure returns (bytes32) {
        return keccak256(
            bytes.concat(
                abi.encode(TH_SINGLE, t.accSeq, t.sendCounter, t.validUntilBlock, t.salt, t.beneficiaryUA),
                abi.encode(_hash(t.yFrom), _hash(t.yTo), _hash(t.cOut), _hash(t.dOut), _hash(t.cDeb), _hash(t.cAud))
            )
        );
    }

    function hashMulti(IZetherToken.ZetherMulti calldata t) internal pure returns (bytes32) {
        return keccak256(
            bytes.concat(
                abi.encode(TH_MULTI, t.accSeq, t.sendCounter, t.validUntilBlock, t.salt, t.beneficiaryUA, t.decoyFee),
                abi.encode(_hash(t.yFrom), _hash(t.dOut), _hash(t.cDeb), _hashLegs(t.legs), keccak256(t.sealedMemo))
            )
        );
    }

    function hashBurn(IZetherToken.ZetherBurn calldata b) internal pure returns (bytes32) {
        return
            keccak256(abi.encode(TH_BURN, b.accSeq, b.sendCounter, b.validUntilBlock, b.beneficiaryUA, _hash(b.yFrom)));
    }

    function hashUnwrap(IConfidentialWrappedToken.Unwrap calldata x) internal pure returns (bytes32) {
        return keccak256(abi.encode(TH_UNWRAP, x));
    }

    function _hash(IZetherToken.G1 calldata g) internal pure returns (bytes32) {
        return keccak256(abi.encode(TH_G1, g));
    }

    function _hashLegs(IZetherToken.ZetherLeg[] calldata legs) private pure returns (bytes32) {
        bytes32[] memory h = new bytes32[](legs.length);
        for (uint256 j; j < h.length; ++j) {
            IZetherToken.ZetherLeg calldata l = legs[j];
            h[j] = keccak256(abi.encode(TH_LEG, _hash(l.yTo), _hash(l.cOut), _hash(l.cAud), _hash(l.dAud)));
        }
        return keccak256(abi.encodePacked(h));
    }

    // ------------------------------------------------------------------ statements (shared with ZetherStatements)

    /// @notice The statement context of the token itself (`address(this)` under `DELEGATECALL`).
    function ctx(ZetherStorage storage s, Env memory e) internal view returns (Ctx memory c) {
        c.ver = _ver();
        c.burnVer = e.burnVer;
        c.registry = e.registry;
        c.token = address(this);
        c.chainUid = e.chainUid;
        c.psid = s.psid;
        c.p = s.p;
        c.fee = s.confidentialFee;
        c.minDecoyFee = s.minDecoyFee;
        c.maxShielded = s.maxShielded;
        c.auditorKey = s.auditorKey;
        c.auditorMode = s.auditorMode;
        c.disclosureMode = s.disclosureMode;
        c.tag = e.tag;
        c.binding = e.binding;
    }

    function acct(Account storage a, uint256 p) internal view returns (Acct memory) {
        return Acct(_pt(a.accC, p), _pt(a.accD, p), a.accSeq, a.sendCounter);
    }

    /// @notice The form `mtxConfidentialTransfer` takes: BUNDLE on a `BUNDLE` token, HASH (commit-reveal) on a `COMPACT` token.
    function defaultMode() internal view returns (ZetherTypes.TransferMode) {
        return $().disclosureMode == ZetherTypes.DisclosureMode.COMPACT
            ? ZetherTypes.TransferMode.HASH
            : ZetherTypes.TransferMode.BUNDLE;
    }

    /// @notice `ZTX_V1_RELAYED` for a non-zero envelope binding, else `ZTX_V1_DIRECT`.
    function tagOf(bytes32 binding) internal pure returns (bytes32) {
        return binding == bytes32(0) ? TAG_DIRECT : TAG_RELAYED;
    }

    /// @notice The binding word of a direct `mtxUnshieldUnwrap`: its leg and `minOut` (controller ruling, pending
    ///         the owner), so a proof lifted from a pending call cannot pick another leg, drop `minOut` or go through
    ///         `mtxUnshield` instead.
    function unwrapBinding(address u, uint256 minOut) internal pure returns (bytes32) {
        return keccak256(abi.encode(TAG_UNWRAP, u, minOut));
    }

    /// @notice `entryRef` (zether.md §12) with `chainUid` (CTR-ZTH-0036); `sendCounter` before the increment.
    function entryRefOf(Ctx memory c, ZetherTypes.UA from, uint64 counter) internal view returns (bytes32) {
        return keccak256(abi.encode(TAG_ENTRY, block.chainid, c.chainUid, c.token, from, uint256(counter)));
    }

    /// @notice The UA of a key given as a point (`ZetherTypes.toUA` of its 128 bytes).
    function uaOf(IZetherToken.G1 calldata y) internal pure returns (ZetherTypes.UA) {
        return ZetherTypes.toUA(abi.encode(y));
    }

    /// @notice The sender of `M` legs, `0 < M ≤ 16`.
    function multiFrom(IZetherToken.ZetherMulti calldata t) internal pure returns (ZetherTypes.UA) {
        uint256 m = t.legs.length;
        if (m == 0 || m > MAX_RECIPIENTS) revert IZetherToken.BadRecipientCount(m);
        return uaOf(t.yFrom);
    }

    /// @notice Every cheap check before verification: the mode, self, registration, fee, `accSeq`, `sendCounter`,
    ///         `validUntilBlock`, the auditor key as a party.
    function prepareSingle(
        Ctx memory c,
        Acct memory a,
        IZetherToken.ZetherSingle calldata t,
        bytes32 auditorUA,
        uint8 auditorCheck
    ) internal view returns (Prepared memory pp) {
        if (c.disclosureMode == ZetherTypes.DisclosureMode.COMPACT) {
            revert IZetherToken.TransferEntryDisabled(uint8(c.disclosureMode));
        }
        pp.from = uaOf(t.yFrom);
        ZetherTypes.UA to = uaOf(t.yTo);
        if (ZetherTypes.UA.unwrap(pp.from) == ZetherTypes.UA.unwrap(to)) revert IZetherToken.SelfTransfer();
        _requireRegistered(c, pp.from);
        _requireRegistered(c, to);
        pp.beneficiary = ZetherTypes.UA.wrap(t.beneficiaryUA);
        pp.fee = _innerFee(c, pp.beneficiary);
        (pp.sendCounter, pp.validUntil) = _checkSeqs(a, t.accSeq, t.sendCounter, t.validUntilBlock);
        pp.salt = t.salt;
        bytes memory ya = _auditorOn(c, _isO(abi.encode(t.cAud)) ? 1 : 0, 1, auditorUA, auditorCheck);
        ZetherTypes.UA[] memory parties = new ZetherTypes.UA[](1);
        parties[0] = to;
        _noAuditorParty(ya, pp.from, parties);
        pp.statement = bytes.concat(
            _header(c, OP_TRANSFER, c.psid, a, pp, 0, 0),
            abi.encode(t.yFrom, t.yTo),
            ya,
            a.accC,
            a.accD,
            abi.encode(t.cOut, t.dOut, t.cDeb, t.cAud)
        );
    }

    /// @notice As `prepareSingle`, for `M` recipients: pairwise distinct, none the sender (nor, with the auditor on, the
    ///         auditor key: `AuditorKeyAsParty`), all registered; a `COMPACT`
    ///         token takes HASH only; the memo exactly on HASH, `salt ‖ sealedMemo`, its hash in the header;
    ///         `minDecoyFee ≤ decoyFee < 2^64` (`DecoyFeeOutOfRange`) and the header's fee word `txFee + M · decoyFee`
    ///         `< 2^64`, so the proof binds the sender's `decoyFee` (no relation change: the fee is already public).
    function prepareMulti(
        Ctx memory c,
        Acct memory a,
        IZetherToken.ZetherMulti calldata t,
        ZetherTypes.TransferMode mode,
        bytes32 auditorUA,
        uint8 auditorCheck
    ) internal view returns (Prepared memory) {
        return prepareMulti(c, a, t, mode, PoolLeg(false, "", 0, auditorUA, auditorCheck));
    }

    /// @notice `prepareMulti` with the pool leg (`PoolLeg`): on, the header's binding is `(ZTX_V1_DIRECT,
    ///         statementDigest)`, the one leg's key the sink, and `minDecoyFee`'s floor not applied (§2: the exemption is
    ///         this parameter, never a token-side skip).
    function prepareMulti(
        Ctx memory c,
        Acct memory a,
        IZetherToken.ZetherMulti calldata t,
        ZetherTypes.TransferMode mode,
        PoolLeg memory leg
    ) internal view returns (Prepared memory pp) {
        if (c.disclosureMode == ZetherTypes.DisclosureMode.COMPACT && mode != ZetherTypes.TransferMode.HASH) {
            revert IZetherToken.TransferEntryDisabled(uint8(c.disclosureMode));
        }
        if (leg.on) (c.tag, c.binding) = (TAG_DIRECT, leg.statementDigest);
        pp.from = uaOf(t.yFrom);
        _requireRegistered(c, pp.from);
        pp.to = leg.on ? _sinkLeg(t.legs, leg.sinkKey) : _recipients(c, t.legs, pp.from);
        pp.beneficiary = ZetherTypes.UA.wrap(t.beneficiaryUA);
        pp.decoyFee = t.decoyFee;
        if ((!leg.on && pp.decoyFee < c.minDecoyFee) || pp.decoyFee >= VALUE_BOUND) {
            revert IZetherToken.DecoyFeeOutOfRange(pp.decoyFee, c.minDecoyFee);
        }
        pp.fee = _innerFee(c, pp.beneficiary) + pp.to.length * pp.decoyFee;
        if (pp.fee >= VALUE_BOUND) revert IZetherToken.AmountOutOfRange(pp.fee, VALUE_BOUND);
        (pp.sendCounter, pp.validUntil) = preTransfer(a, t);
        pp.salt = t.salt;
        bool hashed = mode == ZetherTypes.TransferMode.HASH;
        if (t.sealedMemo.length != (hashed ? 1 + 40 * pp.to.length : 0)) {
            revert IZetherToken.BadPayload(t.sealedMemo.length);
        }
        if (hashed) pp.memoHash = keccak256(bytes.concat(t.salt, t.sealedMemo));
        pp.statement = _multiStatement(
            c,
            a,
            t,
            pp,
            leg.on
                ? (hashed ? ZetherTypes.OP_POOL_DEPOSIT_HASH : ZetherTypes.OP_POOL_DEPOSIT_BUNDLE)
                : (hashed ? OP_MULTI_HASH : OP_MULTI_BUNDLE),
            leg
        );
    }

    /// @notice The transfer's cheap checks, `accSeq`, `sendCounter` and `t.validUntilBlock` (controller call 13 of the
    ///         Zether pool L2 plan): the one check both transfer entries and the hidden deposit (before ZAP-0015 (6)) run.
    function preTransfer(Acct memory a, IZetherToken.ZetherMulti calldata t) internal view returns (uint64, uint256) {
        return _checkSeqs(a, t.accSeq, t.sendCounter, t.validUntilBlock);
    }

    /// @notice `0 < amount ≤ maxShielded` before the statement (`amount + fee < 2^65 < r`), recipient non-zero.
    function prepareUnshield(
        Ctx memory c,
        Acct memory a,
        IZetherToken.ZetherBurn calldata b,
        uint256 amount,
        bytes32 recipient
    ) internal view returns (Prepared memory pp) {
        if (amount == 0 || amount > c.maxShielded) {
            revert IZetherToken.AmountOutOfRange(amount, c.maxShielded);
        }
        if (recipient == 0) revert IZetherToken.ZeroRecipient();
        pp.from = uaOf(b.yFrom);
        _requireRegistered(c, pp.from);
        pp.beneficiary = ZetherTypes.UA.wrap(b.beneficiaryUA);
        pp.fee = _innerFee(c, pp.beneficiary);
        (pp.sendCounter, pp.validUntil) = _checkSeqs(a, b.accSeq, b.sendCounter, b.validUntilBlock);
        pp.statement =
            bytes.concat(_header(c, OP_BURN, c.psid, a, pp, amount, recipient), abi.encode(b.yFrom), a.accC, a.accD);
    }

    // ------------------------------------------------------------------ internals

    /// @dev The 512-byte header (zether.md §7, `…/v3`): `chainUid` at word 3, the salt at word 13 (16 zero bytes ‖ salt,
    ///      CTR-ZTH-0030), `memoHash` at word 14 (CTR-ZTH-0050), `validUntilBlock` at word 15 (review C0-9): all are in what
    ///      the sender proves and signs, so a relayer can neither alter nor drop them. `recipient` (word 12) is a padded
    ///      address or a derived UA (CTR-ZTH-0051).
    function _header(
        Ctx memory c,
        bytes32 op,
        bytes32 psid,
        Acct memory a,
        Prepared memory pp,
        uint256 amount,
        bytes32 recipient
    ) internal view returns (bytes memory) {
        return bytes.concat(
            abi.encode(op, psid, block.chainid, c.chainUid, c.token, c.tag, c.binding, uint256(a.sendCounter)),
            abi.encode(uint256(a.accSeq), pp.fee, pp.beneficiary, amount, recipient, uint128(pp.salt), pp.memoHash),
            abi.encode(pp.validUntil)
        );
    }

    /// @dev `header ‖ Y_f ‖ Y_a ‖ C_acc ‖ D_acc ‖ D_out ‖ C_deb ‖ be32(M) ‖ (Y_tj ‖ C_out_j ‖ C_aud_j ‖ D_aud_j)_j`; the
    ///      mode is in `opTag`.
    function _multiStatement(
        Ctx memory c,
        Acct memory a,
        IZetherToken.ZetherMulti calldata t,
        Prepared memory pp,
        bytes32 op,
        PoolLeg memory leg
    ) private view returns (bytes memory) {
        uint256 nOff = _audOff(t.legs);
        bytes memory ya = leg.on
            ? _auditorPoint(c, nOff, pp.to.length)
            : _auditorOn(c, nOff, pp.to.length, leg.auditorUA, leg.auditorCheck);
        _noAuditorParty(ya, pp.from, pp.to);
        bytes memory head = bytes.concat(
            _header(c, op, c.ver.proofSystemIdMulti(), a, pp, 0, 0), abi.encode(t.yFrom), ya, a.accC, a.accD
        );
        return bytes.concat(head, abi.encode(t.dOut, t.cDeb, pp.to.length), _legPoints(t.legs));
    }

    /// @dev The legs' points in order: `abi.encode(legs)` less its offset and length words (a leg is four static points).
    function _legPoints(IZetherToken.ZetherLeg[] calldata legs) internal pure returns (bytes memory b) {
        b = abi.encode(legs);
        assembly ("memory-safe") {
            let n := sub(mload(b), 64)
            b := add(b, 64)
            mstore(b, n)
        }
    }

    /// @dev With the auditor on (`Y_a ≠ O`), neither the sender nor a recipient is the auditor key (review C0-1;
    ///      the Zether twin of PQZ F-4: a party's ciphertext under `Y_a` would sit next to the auditor copies).
    function _noAuditorParty(bytes memory ya, ZetherTypes.UA from, ZetherTypes.UA[] memory to) internal pure {
        if (_isO(ya)) return;
        bytes32 a = ZetherTypes.UA.unwrap(ZetherTypes.toUA(ya));
        if (ZetherTypes.UA.unwrap(from) == a) revert IZetherToken.AuditorKeyAsParty();
        for (uint256 j; j < to.length; ++j) {
            if (ZetherTypes.UA.unwrap(to[j]) == a) revert IZetherToken.AuditorKeyAsParty();
        }
    }

    /// @dev The pool leg's one recipient: one leg whose key is `sinkKey`; its recipient word 0 (no UA is 0, ZAP-0015 (7)).
    function _sinkLeg(IZetherToken.ZetherLeg[] calldata legs, bytes memory sinkKey)
        private
        pure
        returns (ZetherTypes.UA[] memory to)
    {
        if (legs.length != 1) revert IZetherToken.PoolDepositLegs();
        if (keccak256(abi.encode(legs[0].yTo)) != keccak256(sinkKey)) revert IZetherToken.PoolSinkKey();
        to = new ZetherTypes.UA[](1);
    }

    /// @dev The recipients: none the sender, pairwise distinct, registered.
    function _recipients(Ctx memory c, IZetherToken.ZetherLeg[] calldata legs, ZetherTypes.UA from)
        internal
        view
        returns (ZetherTypes.UA[] memory to)
    {
        uint256 m = legs.length;
        to = new ZetherTypes.UA[](m);
        for (uint256 j; j < m; ++j) {
            to[j] = uaOf(legs[j].yTo);
            bytes32 t = ZetherTypes.UA.unwrap(to[j]);
            if (t == ZetherTypes.UA.unwrap(from)) revert IZetherToken.SelfTransfer();
            for (uint256 k; k < j; ++k) {
                if (ZetherTypes.UA.unwrap(to[k]) == t) revert IZetherToken.DuplicateRecipient(to[j]);
            }
            _requireRegistered(c, to[j]);
        }
    }

    /// @dev `accSeq`, `sendCounter` and `block.number ≤ validUntilBlock` (review C0-9, the PQZ header's rule; the word
    ///      is in the statement, so the proof binds it).
    function _checkSeqs(Acct memory a, uint64 provedAccSeq, uint64 provedSend, uint256 validUntil)
        internal
        view
        returns (uint64, uint256)
    {
        if (block.number > validUntil) revert IZetherToken.TransferExpired(validUntil);
        if (provedAccSeq != a.accSeq) revert IZetherToken.StaleAccSeq(a.accSeq, provedAccSeq);
        if (provedSend != a.sendCounter) revert IZetherToken.StaleSendCounter(a.sendCounter, provedSend);
        return (a.sendCounter, validUntil);
    }

    /// @dev `confidentialFee` when a beneficiary is named: any UA (CTR-ZTH-0005's Change of 2026-12-08), which the token
    ///      checks under an unshield's recipient rule (`ZetherLayer._requireBeneficiary`).
    function _innerFee(Ctx memory c, ZetherTypes.UA beneficiary) internal pure returns (uint256) {
        if (ZetherTypes.UA.unwrap(beneficiary) == bytes32(0)) return 0;
        return c.fee;
    }

    /// @dev Registered on the verifier's curve.
    function _requireRegistered(Ctx memory c, ZetherTypes.UA ua) internal view {
        if (!registeredOn(c.registry, ua)) revert IZetherToken.AccountNotRegistered(ua);
    }

    /// @notice `ua` is registered as `zether-bls12381` (accounts.md §1.13: `kindOf`).
    function registeredOn(address registry, ZetherTypes.UA ua) internal view returns (bool) {
        return IUARegistry(registry).kindOf(ZetherTypes.UA.unwrap(ua)) == ZetherTypes.KIND_ZETHER_BLS12381;
    }

    /// @dev An owner op (roll-over, mode): a registered Zether UA only (owner ruling 2026-10-20; checked first by both entry
    ///      points: any other kind or an unregistered id reverts `AccountNotRegistered`), its Schnorr by `x` through `requireAuthorized` under
    ///      `zether-owner`, `sig.signature` the Schnorr (UA-6 U9; `Y` from the record).
    function _requireOwner(Env memory e, ZetherTypes.UA ua, bytes32 digest, IUARegistry.UASig calldata sig)
        private
        view
    {
        IUARegistry(e.registry).requireAuthorized(ZetherTypes.UA.unwrap(ua), UAKinds.PURPOSE_ZETHER_OWNER, digest, sig);
    }

    /// @dev The proof is the spending authority (knowledge of `x`; UA-6 U9: no registry call, `from` registered by
    ///      `kindOf` in the prepare step): a transfer on the transfer verifier `c.ver`, a burn on the burn verifier
    ///      `c.burnVer`, both immutables of the implementation (CTR-ZTH-0020); their range proofs on the inner-product
    ///      verifier each of them fixes.
    function _check(Ctx memory c, Prepared memory pp, bytes calldata proof, bytes32 op) private view {
        bool ok = op == OP_TRANSFER
            ? c.ver.verifyTransfer(pp.statement, proof)
            : op == OP_BURN ? c.burnVer.verifyBurn(pp.statement, proof) : c.ver.verifyTransferMulti(pp.statement, proof);
        if (!ok) revert IZetherToken.ProofRejected();
    }

    /// @dev The inner fee leaves the shielded set (D19, CTR-ZTH-0051): `totalShielded -= fee`; the layer then moves
    ///      `fee · shieldScale` public units from `SHIELD_POOL` to the beneficiary's public balance (no `pend_ben`).
    function _payFee(ZetherStorage storage s, Prepared memory pp) internal {
        if (pp.fee != 0) s.totalShielded -= pp.fee;
    }

    /// @dev `sendCounter_f++` once; the `entryRef` of this debit (with the counter before the increment).
    function _sent(ZetherStorage storage s, Ctx memory c, Prepared memory pp) internal returns (bytes32) {
        s.acct[pp.from].sendCounter = pp.sendCounter + 1;
        return entryRefOf(c, pp.from, pp.sendCounter);
    }

    /// @dev `acc_f −= (C_deb + [fee]G, D_out)`.
    function _debit(Ctx memory c, Account storage a, bytes memory cDeb, bytes memory dOut, uint256 fee) internal {
        bytes memory cc = c.ver.g1Sub(_pt(a.accC, c.p), cDeb);
        if (fee != 0) cc = c.ver.g1Sub(cc, c.ver.g1MulBase(fee));
        a.accC = cc;
        a.accD = c.ver.g1Sub(_pt(a.accD, c.p), dOut);
    }

    /// @dev `pending[ua] += (cPt, dPt)`, `pendingSeq + 1`; internal for the pool's `ZETHER` leg (ZAP-0021).
    function _credit(ZetherStorage storage s, ZetherTypes.UA ua, bytes memory cPt, bytes memory dPt) internal {
        Account storage a = s.acct[ua];
        uint256 p = s.p;
        IZetherVerifier v = _ver();
        a.pendC = v.g1Add(_pt(a.pendC, p), cPt);
        if (dPt.length != 0) a.pendD = v.g1Add(_pt(a.pendD, p), dPt);
        a.pendingSeq += 1;
    }

    /// @dev `_credit` of a leg of `ref`, which its `pendingSeq` names from now on (PFS-0001).
    function _creditRef(ZetherStorage storage s, ZetherTypes.UA ua, bytes memory cPt, bytes memory dPt, bytes32 ref)
        internal
    {
        _credit(s, ua, cPt, dPt);
        s.creditRefs[ua][s.acct[ua].pendingSeq] = ref;
    }

    /// @dev PFS-0002: the two words `entryRef` is a hash of (`entryRefOf`).
    function _origin(ZetherStorage storage s, bytes32 entryRef, Prepared memory pp) internal {
        EntryRecord storage o = s.entryRecords[entryRef];
        (o.fromUA, o.sendCounter) = (ZetherTypes.UA.unwrap(pp.from), pp.sendCounter);
    }

    /// @dev `acc += pending; pending = O; accSeq++`, only with a new credit. Never called by a transfer or an unshield.
    function _rollOver(ZetherStorage storage s, ZetherTypes.UA ua) private {
        Account storage a = s.acct[ua];
        if (a.pendingSeq == a.lastRolledPendingSeq) return;
        uint256 p = s.p;
        IZetherVerifier v = _ver();
        a.accC = v.g1Add(_pt(a.accC, p), _pt(a.pendC, p));
        a.accD = v.g1Add(_pt(a.accD, p), _pt(a.pendD, p));
        delete a.pendC;
        delete a.pendD;
        a.accSeq += 1;
        a.lastRolledPendingSeq = a.pendingSeq;
        emit IConfidentialToken.RolledOver(ZetherTypes.UA.unwrap(ua), a.accSeq, 0, 0);
    }

    // ------------------------------------------------------------------ the record

    /// @dev ABS-0008, an audited transfer (`C_aud ≠ O`; one leg tells for all, `_auditorPoint`). An entry of the list: its UA,
    ///      and the flag when it is not 0. The shared auditor (also one with an entry, and a pool's, which names none): on a token
    ///      created with bit 32 `(shared, flag, epoch)` always; on any other the flag and the epoch, unwritten when both are 0.
    function _auditorEntry(ZetherStorage storage s, bytes32 entryRef, bytes memory cAud, bytes32 auditorUA, uint8 check)
        internal
    {
        if (_isO(cAud)) return;
        if (auditorUA != 0 && auditorUA != ZetherTypes.UA.unwrap(ZetherTypes.toUA(s.auditorKey))) {
            s.entryAuditorUA[entryRef] = auditorUA;
            if (check != 0) s.entryAuditorMeta[entryRef] = AuditorMeta(0, check, false);
            return;
        }
        uint32 e = s.auditorEpoch;
        if (s.auditorList || e != 0 || check != 0) s.entryAuditorMeta[entryRef] = AuditorMeta(e, check, s.auditorList);
    }

    /// @dev BUNDLE: the record `R` inline in state; HASH (commit-reveal): `R` by SSTORE2 (the slot holds the pointer), the
    ///      sender memo next to it, `R` also in `TransferBundles` (CTR-ZTH-0038, CTR-ZTH-0050, review C0-3). Every mode keeps
    ///      `R` in state.
    function _storeRecord(
        ZetherStorage storage s,
        bytes32 entryRef,
        IZetherToken.ZetherMulti calldata t,
        Prepared memory pp,
        bytes memory dOut,
        ZetherTypes.TransferMode mode
    ) private {
        bytes memory r = _record(pp.salt, t.legs, dOut);
        if (mode == ZetherTypes.TransferMode.BUNDLE) {
            s.entries[entryRef] = r;
        } else {
            s.entryPtrs[entryRef].ptr = SSTORE2.write(r); // the word was 0: `_sent`'s reference is new
            s.memos[entryRef] = bytes.concat(t.salt, t.sealedMemo);
            emit IZetherToken.TransferBundles(entryRef, r);
        }
    }

    /// @dev `R = salt ‖ B_1 ‖ … ‖ B_M`, `B_j = Y_tj ‖ C_out_j ‖ D_out ‖ C_aud_j ‖ D_aud_j` (5 points, review C0-1; the
    ///      single format's `B` keeps 4, its auditor copy being under `s`).
    function _record(bytes16 salt, IZetherToken.ZetherLeg[] calldata legs, bytes memory dOut)
        private
        pure
        returns (bytes memory b)
    {
        b = abi.encodePacked(salt);
        for (uint256 j; j < legs.length; ++j) {
            IZetherToken.ZetherLeg calldata l = legs[j];
            b = bytes.concat(b, abi.encode(l.yTo, l.cOut), dOut, abi.encode(l.cAud, l.dAud));
        }
    }

    /// @dev `Y_a` of the statement (CTR-ZTH-0042) by the token's auditor mode: `NONE` takes every `C_aud_j = O` (`Y_a = O`);
    ///      `FULL` every `C_aud_j ≠ O` (the key); `OPTIONAL` either, all or nothing across the legs (a mix reverts).
    function _auditorPoint(Ctx memory c, uint256 nOff, uint256 m) internal pure returns (bytes memory) {
        if (c.auditorMode == ZetherTypes.AuditorMode.NONE) {
            if (nOff != m) revert IZetherToken.AuditorForbidden();
            return new bytes(c.p);
        }
        if (nOff == 0) return c.auditorKey;
        if (c.auditorMode == ZetherTypes.AuditorMode.FULL) revert IZetherToken.AuditorRequired();
        if (nOff != m) revert IZetherToken.AuditorLegsMixed();
        return new bytes(c.p);
    }

    /// @dev `_auditorPoint` of a payment that names its auditor (ABS-0001, ABS-0015). The copy off: both fields 0
    ///      (`AuditorForbidden`; on a landing `select` and `requireAssigned` ran first, so a UA off the list answers
    ///      `AuditorNotListed` and a listed one that fails its flag `AuditorNotAssigned`), the binding as given. On: the
    ///      statement's key is the named auditor's, a known flag, and on a direct call the binding is the two fields' digest
    ///      (ABS-0011), so the proof binds what no envelope does. Before the header is built.
    function _auditorOn(Ctx memory c, uint256 nOff, uint256 m, bytes32 auditorUA, uint8 auditorCheck)
        internal
        pure
        returns (bytes memory ya)
    {
        ya = _auditorPoint(c, nOff, m);
        if (nOff != 0) {
            if (auditorUA != 0 || auditorCheck != 0) revert IZetherToken.AuditorForbidden();
            return ya;
        }
        if (ZetherTypes.UA.unwrap(ZetherTypes.toUA(ya)) != auditorUA) {
            revert IConfidentialToken.AuditorNotListed(auditorUA);
        }
        if (auditorCheck > ZetherAuditorLib.CHECK_RECIPIENT) revert IConfidentialToken.BadAuditorCheck(auditorCheck);
        if (c.tag == TAG_DIRECT) c.binding = auditorBinding(auditorUA, auditorCheck);
    }

    /// @notice The binding word of a direct payment with the auditor on (ABS-0011).
    function auditorBinding(bytes32 auditorUA, uint8 auditorCheck) internal pure returns (bytes32) {
        return keccak256(abi.encode(TAG_AUDITOR, auditorUA, auditorCheck));
    }

    /// @dev Number of the legs with `C_aud_j = O` (the verifier then requires `D_aud_j = O` too).
    function _audOff(IZetherToken.ZetherLeg[] calldata legs) internal pure returns (uint256 n) {
        for (uint256 j; j < legs.length; ++j) {
            if (_isO(abi.encode(legs[j].cAud))) ++n;
        }
    }

    /// @dev The stored point, or `O` when never written.
    function _pt(bytes storage b, uint256 p) internal view returns (bytes memory) {
        return b.length == 0 ? new bytes(p) : b;
    }

    function _isO(bytes memory a) internal pure returns (bool) {
        return keccak256(a) == keccak256(new bytes(a.length));
    }
}
