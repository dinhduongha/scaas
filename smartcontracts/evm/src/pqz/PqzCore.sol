// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {IFactoryToken} from "../factory/IFactoryToken.sol";
import {ChainEnvCode} from "../factory/ChainEnvCode.sol";
import {SaltedEIP712Core} from "../common/SaltedEIP712.sol";
import {IUARegistry} from "../ua/IUARegistry.sol";
import {UAKinds} from "../ua/UAKinds.sol";
import {IUALedger} from "../metatx/IUALedger.sol";
import {MetaTxLib} from "../common/MetaTxLib.sol";
import {SSTORE2} from "../common/SSTORE2.sol";
import {SigCheck} from "../common/SigCheck.sol";
import {MessageHashUtils} from "@openzeppelin/contracts/utils/cryptography/MessageHashUtils.sol";
import {ZetherTypes} from "../zether/ZetherTypes.sol";
import {IPqzToken} from "./IPqzToken.sol";
import {IConfidentialToken} from "../confidential/IConfidentialToken.sol";
import {PqzCt} from "./PqzCt.sol";
import {PqzSet, PQZ_ACC_WORDS} from "./PqzSet.sol";
import {PqzKeyVerifier} from "./PqzKeyVerifier.sol";
import {PqzAuditorLib} from "./PqzAuditorLib.sol";
import {PqzPoolStmtLib} from "./pool/PqzPoolStmtLib.sol";
import {IPqzPool} from "./pool/IPqzPool.sol";
import {POOL_SINK} from "./pool/PqzPoolTypes.sol";

/// @title The PQZ layer of the `*_PQZ` kinds (CTR-PQZ-0015, CTR-PQZ-0022; P6g plan D1), in the ERC-7201 namespace
///        `scaas.pqz`: statements, the precompile call, account updates, rollover, shield / burn, entries, disclosure.
/// @notice **UNAUDITED.** External library, run by `DELEGATECALL` (`address(this)` is the
///         token); the token keeps the public ERC-20 side and the entry points (`PqzLayer`). Byte layouts:
///         pq-zero-knowledge.md §7.4–§7.9 and §8.1; every size from the build's parameter set (`PqzSet`, one set per
///         build). Ciphertexts live in state (plan 5h D1–D3, CTR-PQZ-0007): one SSTORE2 op
///         blob per debit (`R ‖ v_f`, or a burn's `u' ‖ v_f`), one slot per pending entry pointing into a blob (or a
///         TRIVIAL entry: a public amount), `acc` a reference to the last debit's blob or materialised in slots by
///         rollovers; stored coefficients packed at `PACK_BITS` (P46, `PqzCt`: blobs and `acc` slots; calldata, the
///         statement and the precompile input keep 64-bit lanes); every debit rebuilds `T` from state (an optional
///         calldata hint for a materialised `acc`: its packed stream). Every
///         statement is built once, in a buffer `u8(op) ‖ be32(len) ‖ stmt ‖ proof` that is the precompile input
///         (P6g D13); the typed `PqzAuth` of it in the token's domain (TS-D19) is checked by the registry
///         (`requireAuthorized`, the signing UA's own signature, purpose `zether-auth`) before the precompile. The account is
///         the signing UA; its PQZ key is an attribute of its registry record (UA-6 U7), so a UA without one is no
///         PQZ account (`AccountNotRegistered`); there is no `authRef`.
library PqzCore {
    /// @dev Plan 5h D2 / D3. Invariants: `cleared ≤ floor ≤ rolled ≤ pendingCount`; every index `≥ rolled` is pending,
    ///      `[floor, rolled)` is inside `acc` (with the last debit's `(u, v_f)`), `pending[i]` exists for every `i <
    ///      pendingCount` (group 3h PP-1: no slot is ever deleted; `cleared` only marks where the contract stops reading).
    ///      `pending[i]` = `blob(160) ‖ uOff(16) ‖ vOff(16) ‖ block(64)` (`u` and `v` at those byte offsets of the blob's
    ///      data); `vOff = 0` is a TRIVIAL entry (D18) whose amount is the low 64 bits of the blob field and whose `uOff` is the
    ///      number of its shields' records less one (PFS-0009, `shieldPayers`). `acc` is
    ///      `(accBlob, accU, accV)` (0: `Trivial(0)`) unless `flags & MAT`: then `accWords`, with `accHash` the keccak of
    ///      the packed stream (`PqzCt.CTP` bytes). Offsets are into the packed blob data (P46).
    struct Account {
        uint64 pendingCount;
        uint64 rolled;
        uint64 floor;
        uint64 cleared;
        address accBlob;
        uint16 accU;
        uint16 accV;
        uint32 accUnits;
        uint8 flags; // MAT | PREP0 | PREP1
        // group 3h (PP-2): the counter + 1 of this account's last debit (0: never debited), in the slot 3g's `sendCounter`
        // left (`PqzStorage.sendCounter` per UA)
        uint64 lastDebit;
        // CTR-PQZ-0041 (opening tokens): the holder-signed rollover's nonce, +1 per accepted `mtxRollOverSigned`
        uint64 rollSeq;
        bytes32 accHash;
        mapping(uint64 => uint256) pending;
        // P46: `PqzCt.ACC_WORDS` slots, each `not(packed stream word)`; written non-zero (`ACC_MARK`) by `prepareAcc`, never
        // zeroed (D3: a reduced `acc` never stores 0, see `PqzCt.ACC_WORDS`)
        uint256[PQZ_ACC_WORDS] accWords;
    }

    /// @custom:storage-location erc7201:scaas.pqz
    struct PqzStorage {
        address pqz;
        ZetherTypes.DisclosureMode disclosureMode;
        ZetherTypes.AuditorMode auditorMode;
        uint8 pqzVerifyMode; // group 3f (spec §3): byte 22 of slot 0, `PRECOMPILE` 0 / `OFFCHAIN` 1, written by `init` only
        uint8 proofStore; // group 3h (PP-4, C8): byte 23 of slot 0, `NONE` 0 / `LOG` 1 for the next debit (`init`, bit 24's setter)
        // the three-key model (CTR-PQZ-0037), bytes 24 and 25 of slot 0, written by `init` only: the key class (`OFFCHAIN` with
        // `pqzOwnKey` false: `offchain-shared`, scope 0; true: `offchain-token`, scope the token) and the sealed opening
        bool pqzOwnKey;
        bool pqzOpening;
        /// @dev Bit 32 (set-auditor spec §6, CTR-PQZ-0043): the replacements of the auditor UA so far, slot 0 byte 26 (read
        ///      with `auditorMode` by every debit, no extra storage read).
        uint32 auditorEpoch;
        /// @dev Created with bit 32 (ABS-0008), fixed at `init`; slot 0 byte 30. Disabling the bit later does not clear it.
        bool auditorList;
        uint8 pqzProofCarry; // CTR-PQZ-0082: byte 31 of slot 0, the last free one: `PROOF` 0 / `HASH` 1, written by `init` only
        address verifier;
        bytes32 psid;
        uint256 shieldScale;
        uint256 maxShielded;
        uint256 confidentialFee;
        uint256 totalShielded;
        bytes32 auditorUA;
        mapping(bytes32 => mapping(uint64 => Account)) acct; // group 3g (KV-6): per `(ua, key version)`
        mapping(bytes32 => EntryPtr) entryPtr; // the op blob `R ‖ v_f` of a transfer, both storage modes (D11)
        mapping(bytes32 => bytes) memos; // commit-reveal: the sender memo
        uint256 minDecoyFee; // op 7: the least per-leg `decoyFee` (owner 2026-10-20), immutable
        mapping(bytes32 => uint64) sendCounter; // group 3g (KV-6): one per UA, advanced by a debit of any version
        // group 3f (spec §4.4), read on the `OFFCHAIN` branch only: the verifier UA (0: revoked), its shape frozen at
        // assignment, then the epoch, fixed, the notice period stored at init and a pending transfer's `eta` in one slot
        bytes32 pqzVerifierUA;
        bytes32 pqzVerifierShape;
        uint32 pqzVerifierEpoch;
        bool pqzVerifierFixed;
        uint64 noticePeriod;
        uint64 eta;
        bytes32 pqzPendingVerifier;
        bytes32 pqzProposer;
        uint32 pqzProposerGeneration;
        // group 3h (PP-2): one record per debit, keyed by the debiting UA and its counter before the increment; written
        // once by the debit, never changed
        mapping(bytes32 => mapping(uint64 => DebitRecord)) debitRec;
        // round 3t (CTR-PQZ-0036), read on the `OFFCHAIN` branch only: the fee, its immutable cap, a pending increase and its
        // `eta` in one slot; the increase's proposer and its admin generation (the pending verifier's pattern, slots 16-18)
        uint64 verifierFee;
        uint64 verifierFeeMax;
        uint64 verifierFeePending;
        uint64 verifierFeeEta;
        bytes32 verifierFeeProposer;
        uint32 verifierFeeProposerGeneration;
        /// @dev Bit 32's stored proposal (set-auditor spec §5.1, §6), in slot 22's free bytes and after: `eta` (0: none), the
        ///      proposer's role epoch, the proposer, the proposed UA.
        uint64 auditorEta;
        uint32 auditorProposerRoleEpoch;
        uint16 verifierFeeVersion; // PFS-0015, in slot 22's free bytes: the version of `verifierFee` (0: never one)
        bytes32 auditorProposer;
        bytes32 pendingAuditorUA;
        /// @dev Epoch → the auditor UA of that epoch, for every epoch below `auditorEpoch` (written once, at the epoch's end).
        mapping(uint32 => bytes32) auditorUAs;
        /// @dev What an audited entry records of its auditor (ABS-0008; absent: the shared auditor of epoch 0 on a token created
        ///      without bit 32, no reading on one created with it).
        mapping(bytes32 => AuditorMeta) entryAuditorMeta;
        /// @dev PTX-0034: the record of each blob of a taxed payment (op 16), written once by the payment.
        mapping(address => TaxedRecord) taxedBlobs;
        /// @dev PFS-0015: a row per version of `verifierFee`, written by the setter's call (or `init`) that began it, never after.
        mapping(uint16 => VerifierFeeRow) verifierFeeRows;
        /// @dev The token's auditor list by auditor UA (ABS-0003; `PqzAuditorLib`). An entry is never removed.
        mapping(bytes32 => ListedAuditor) listedAuditors;
        /// @dev `keccak256(key bytes)` → the auditor that brought the key first (ABS-0003): written by an enrolment and by the
        ///      apply of `setAuditorUA`, never cleared, never by a payment.
        mapping(bytes32 => bytes32) auditorKeyOwner;
        /// @dev The assignments (ABS-0004): a UA's own auditor, a UA's group, a group's auditor; 0 for none.
        mapping(bytes32 => bytes32) uaAuditors;
        mapping(bytes32 => uint32) uaGroups;
        mapping(uint32 => bytes32) groupAuditors;
        /// @dev The list auditor of an audited entry (ABS-0008); absent for the shared auditor's.
        mapping(bytes32 => bytes32) entryAuditorUA;
        /// @dev PFS-0009: `(ua, key version, slot, k)` → the `k`-th record of who paid a shield's slot, and the payer's UA when it
        ///      is a derived one (`payer` is `UA_POOL` then). A record another followed is never written again.
        mapping(bytes32 => mapping(uint64 => mapping(uint64 => mapping(uint256 => ShieldRecord)))) shieldPayers;
        mapping(bytes32 => mapping(uint64 => mapping(uint64 => mapping(uint256 => bytes32)))) shieldPayerUAs;
        /// @dev PFS-0031: verifier epoch → the verifier UA of that epoch, written by the creation of an `OFFCHAIN` token and by each
        ///      transfer; 0 for a revoked epoch.
        mapping(uint32 => bytes32) verifierUAs;
        // a payment with a second auditor C (SAU-0034, SAU-0038; `PqzSecondAuditorStore`): every map its own, no built one is written
        // but the state's auditor's record of the entry
        mapping(bytes32 => bytes32) entrySecondAuditor;
        mapping(bytes32 => uint256) entrySecondAuditorMeta;
        /// @dev The payment reference's commitment of a transfer or a pool payout, never written for 0.
        mapping(bytes32 => bytes32) entrySecondAuditorPayId;
        /// @dev C → the `ref` of every payment that named it, in landing order; never trimmed.
        mapping(bytes32 => bytes32[]) secondAuditorEntries;
        mapping(bytes32 => EntryPtr) secondAuditorPtrs;
        mapping(bytes32 => bytes) secondAuditorMemos;
        /// @dev A taxed payment's record, by `ref` (its twin's is by blob); `other` the fee blob or the second group's.
        mapping(bytes32 => TaxedBlob) secondAuditorTaxedBlobs;
        /// @dev SAU-0078: a split transfer's second blob, by `ref`; unwritten for every other entry.
        mapping(bytes32 => address) secondAuditorOther;
    }

    /// @notice One word: the op blob, and for a taxed payment from a balance (op 16) the versions of the words it was proven
    ///         against (PFS-0011), the verifier fee's version and whether a beneficiary was paid (PFS-0015).
    struct EntryPtr {
        address blob;
        uint16 termsVersion;
        uint16 minAmtVersion;
        uint16 feeFloorsVersion;
        uint16 verifierFeeVersion;
        bool publicFee;
    }

    /// @notice PFS-0009, one word: a payer and what it shielded, in shielded units (at most its slot's sum, below 2^64).
    struct ShieldRecord {
        address payer;
        uint64 amount;
    }

    /// @notice A list entry (ABS-0003), one word: on the list while `enabled` from `eta` on; `keyVersion` the one its auditor
    ///         consented with. `enrolled` once it had a consent (a version 0 is a version).
    struct ListedAuditor {
        bool enrolled;
        bool enabled;
        uint64 eta;
        uint64 keyVersion;
    }

    /// @notice One word (ABS-0008): the shared line's epoch, where `entryAuditorEpoch` had it, the payment's `auditorCheck`, and
    ///         whether the auditor was the shared one (written on a token created with bit 32 only).
    struct AuditorMeta {
        uint32 epoch;
        uint8 auditorCheck;
        bool shared;
    }

    /// @notice A taxed blob's record: its word, and the list auditor's UA (ABS-0010; unwritten for the shared auditor's).
    struct TaxedRecord {
        TaxedBlob w;
        bytes32 auditorUA;
    }

    /// @dev PTX-0034, one word: what places every object of a taxed payment's blob (`part` 1 the main blob, 2 the fee blob), its
    ///      class, the auditor epoch of its landing (0 with the auditor off) and the other blob (a main blob without one: 0).
    ///      PPX-0044 keeps the word: `part`'s low two bits are the part, `PART_POOL` a taxed pool payout, `PART_FEE_SHARED` its
    ///      fee leg in the main blob. ABS-0010, in its free bits: `PART_SHARED` as `AuditorMeta.shared`, two bits of
    ///      `auditorCheck` from `PART_CHECK` on; `auditorEpoch` is 0 for a list auditor.
    struct TaxedBlob {
        address other;
        uint32 auditorEpoch;
        uint8 taxClass;
        uint8 part;
        bool opening;
        bool auditorOn;
        bool feeLeg;
        bool envelope0;
        bool envelope1;
        bool sealedRef;
    }

    uint8 internal constant PART = 3;
    uint8 internal constant PART_POOL = 4;
    uint8 internal constant PART_FEE_SHARED = 8;
    uint8 internal constant PART_SHARED = 16;
    uint8 internal constant PART_CHECK = 5; // a shift
    uint8 internal constant PART_SPLIT = 128; // SAU-0038, set by a payment with C only: `other` is the second group

    /// @dev PFS-0015, one word: a verifier fee, and the block and the time from which it is in force.
    struct VerifierFeeRow {
        uint64 fee;
        uint64 fromBlock;
        uint64 inForceFrom;
    }

    /// @dev Group 3h (pqz-proof-path spec §2.2, PP-2): `w0 = prevBlob(160) ‖ p(64) ‖ Δp(16) ‖ proofStore(8) ‖ flags(8)`
    ///      (`flags` bit 0 `RECORD` always, so a written record is never the zero word; bit 1 `WIDE` = `w1` written);
    ///      `w1 = shieldIn(64) ‖ keyVersion(64) ‖ prevCounter(64) ‖ 0(64)`, written only when `shieldIn ≠ 0`, `keyVersion
    ///      ≠ 0` or the account's previous debit is not `k − 1` (R1); `proofHash` the hash of the debit's proof, always (CTR-PQZ-0083).
    struct DebitRecord {
        uint256 w0;
        uint256 w1;
        bytes32 proofHash;
    }

    /// @notice The token's immutables a call needs and the statement's `envelopeBinding` word (0 direct).
    ///         A burn's public part rides along: `amount = 0` and `recipient = 0` is a refresh (0 for other ops).
    struct Env {
        address registry;
        bytes32 chainUid;
        bytes32 binding;
        uint256 amount;
        bytes32 recipient; // a padded address or a derived UA (UA-5c)
        ZetherTypes.TransferMode mode;
        bytes32 domainSeparator; // the token's EIP-712 domain: `PqzAuth` is typed under it (TS-D19)
    }

    /// @dev What a statement view of a linked library needs of `PqzLayer._envOf`: no domain, which no statement reads.
    function viewEnv(bytes32 binding) internal view returns (Env memory e) {
        ChainEnvCode.Head memory h = ChainEnvCode.head();
        if (h.chainUid == 0) revert SaltedEIP712Core.ChainUidZero();
        (e.registry, e.chainUid, e.binding) = (h.registry, h.chainUid, binding);
    }

    /// @dev One debit as checked: the header words and the key pointers.
    struct Op {
        bytes32 opTag;
        uint8 op;
        bytes32 from;
        bytes32 to;
        bytes32 ben;
        uint256 fee;
        uint256 amount;
        bytes32 recipient;
        uint64 sendCounter;
        uint64 p;
        uint64 kv; // the debited key version (`keyVersion`, KV-8), captured with its key once in `_common`
        uint64 cur; // the sender's current version, read in the same call
        uint64 verT; // op 1: the receiver's current version, read once with its key (KV-7)
        uint256 validUntil;
        uint256 auditorOn;
        uint256 shieldIn; // the same-call top-up from the signer's public balance (`plainUsed` before 5h, header word 480)
        bytes16 salt;
        bytes32 memoHash;
        bytes32 ownTag; // group 3h (PP-3): the holder's tag of this debit, in the blob tail, bound by `memoHash`
        uint64 verA; // group 3h (R2): the auditor's current version, read once with its key
        bytes32 auditorUA; // with the copies on: the named auditor, the shared one on a hidden deposit's step 1
        bytes32[3] named; // the auditor the payment names (ABS-0001, ABS-0010): UA, key version, check; 0 for every other op
        address keyF;
        address keyT;
        address keyA;
        address[] keys; // op 7: the legs' key pointers
        uint64[] vers; // op 7: the legs' current versions, read once with their keys (KV-7)
        bytes32[] rec; // op 7: the legs' UAs
        uint256 legs; // op 7: M
        uint256 decoyFee; // op 7: the sender's per-leg fee `d`
        uint256 verifierFee; // round 3t (CTR-PQZ-0036): the `OFFCHAIN` verifier fee in this op's fee word (0 on `PRECOMPILE`)
        uint256 groups; // op 7: G = ⌈M / S_AUD⌉ with the auditor, ⌈M / 4⌉ without (`_groups`, R0-1)
        uint256 outLen;
        uint256 stLen;
        address registry;
        bytes32 chainUid;
        ZetherTypes.TransferMode mode;
        bytes32 domainSeparator;
        bytes32 proofHash; // CTR-PQZ-0083, set by `_check`: here and not on its stack, which via-IR has no slot left on
    }

    /// @dev What a settled debit moved through `totalShielded`, for the token to move through `SHIELD_POOL` exactly
    ///      (D19; the library decides, the token pays — as Zether's returned fee): `shieldIn` in, then `fee` out:
    ///      `decoyFee` to each of the `legs` leg UAs (op 7), `verifierFee` to `verifier` (round 3t, CTR-PQZ-0036), the rest
    ///      (txFee) to `ben`.
    struct Paid {
        uint256 shieldIn;
        bytes32 ben;
        uint256 fee;
        uint256 decoyFee;
        uint256 legs;
        uint256 verifierFee;
        bytes32 verifier;
    }

    /// @dev After `_check` passed: `verifier` the UA whose verdict was accepted (its epoch matched), never 0 with a fee (I-V3).
    function _paid(Op memory o) internal view returns (Paid memory) {
        return Paid(
            o.shieldIn,
            o.ben,
            o.fee,
            o.decoyFee,
            o.legs,
            o.verifierFee,
            o.verifierFee == 0 ? bytes32(0) : $().pqzVerifierUA
        );
    }

    /// @notice Round 3t (CTR-PQZ-0036, spec §6.1, §6.4): the verifier fee's payee before effects, for the fee-recipient check
    ///         (CTR-AS-0025): the current verifier UA on an `OFFCHAIN` token whose fee is not 0, else 0 (nothing checked).
    function verifierPayee() internal view returns (bytes32) {
        PqzStorage storage s = $();
        return s.pqzVerifyMode == OFFCHAIN && s.verifierFee != 0 ? s.pqzVerifierUA : bytes32(0);
    }

    // keccak256(abi.encode(uint256(keccak256("scaas.pqz")) - 1)) & ~bytes32(uint256(0xff))
    bytes32 internal constant _STORAGE = 0xda865ec17214f25b93cdb133d719c79392c290a4b9089fd0bba156256c521500;

    bytes32 internal constant TAG_ENVELOPE = keccak256("SCAAS-PQZ-ENVELOPE-V1");
    bytes32 internal constant TAG_UA_ENVELOPE = keccak256("SCAAS-PQZ-UA-ENVELOPE-V1");
    bytes32 internal constant TAG_UNWRAP = keccak256("SCAAS-PQZ-UNWRAP-V1");
    /// @notice A transfer's `envelopeBinding` word is `keccak256(abi.encode(b, uint8(mode)))`, `b` = `TAG_DIRECT_MODE`
    ///         direct (review W-A) or the envelope's binding relayed (plan 5h D15, review L1): the statement, hence
    ///         `authSig`, names the storage mode on both paths.
    bytes32 internal constant TAG_DIRECT_MODE = keccak256("SCAAS-PQZ-DIRECT-MODE-V1");
    /// @notice Round 3t (Fable P1-1, CTR-PQZ-0025's Change): the direct transfer's binding on an `OFFCHAIN` token, which also
    ///         binds the fee in force: `keccak256(abi.encode(TAG_DIRECT_MODE_VF, uint8(mode), uint256(verifierFee)))`.
    bytes32 internal constant TAG_DIRECT_MODE_VF = 0x822f04ee19aa5a54b870d8babefc1258b09f62ef5bdd149928367a05388476a8; // keccak256("SCAAS-PQZ-DIRECT-MODE-VF-V1")
    bytes32 internal constant TAG_ENTRY = keccak256("SCAAS-PQZ-ENTRY-V1");
    /// @notice The authority's typed struct (TS-D19): `op`, the 20 statement header words verbatim, the rest of the
    ///         statement by hash, the proof by hash (`proofHash`, ARCH-POS-0033, owner 2026-11-30: the token hashes the
    ///         calldata proof, so one signature authorizes the op and binds its proof), then the payment's named auditor, its key
    ///         version and the check flag (ABS-0010; 0 on a burn, a refresh and a pool deposit). Purpose `zether-auth`, the
    ///         token's domain.
    bytes32 internal constant AUTH_TYPEHASH = keccak256(
        "PqzAuth(uint8 op,bytes32 opTag,bytes32 psid,uint256 chainId,address token,address registry,bytes32 from,bytes32 to,bytes32 beneficiary,uint256 fee,uint256 amount,bytes32 recipient,uint64 sendCounter,uint64 p,uint256 validUntilBlock,bool auditorOn,uint256 shieldIn,bytes32 chainUid,bytes32 binding,uint128 salt,bytes32 memoHash,bytes32 bodyHash,bytes32 proofHash,bytes32 auditorUA,uint64 auditorKeyVersion,uint8 auditorCheck)"
    );
    /// @notice CTR-PQZ-0041: the holder's rollover on an opening token, in the token's domain, purpose `zether-auth`.
    bytes32 internal constant ROLL_OVER_TYPEHASH = keccak256(
        "PqzRollOver(bytes32 ua,uint64 keyVersion,uint64 rollSeq,uint64 rolled,uint64 n,uint64[] skip,bytes32 entriesHash,uint64 validUntilBlock,bytes32 chainUid)"
    );
    bytes32 internal constant OP_TRANSFER = 0xef22f3d1c1fc2edc565522eb73ca8cb782e8780eaf9b1f677965dd0cd5275414;
    bytes32 internal constant OP_BURN = 0x7383374d83fbb89f84ee079bff7a2742e4acb70f64b0b1e2ef40c34fb4cc1407;
    bytes32 internal constant OP_REFRESH = 0xf118f2df0f018062e2d4c296a01707dcd7ad7c85f6981d68517ac8b2cd75eede;
    bytes32 internal constant OP_DS = 0x868cc07c6ac389251ad6573f65fe35ee4dad66ee305f90c711af904bf5ceef3f;
    bytes32 internal constant OP_DR = 0xd8356cfbd875acb80fe8a8127a57b5c549d20fd65b9acca8672186a1a4296456;
    bytes32 internal constant OP_DA = 0xd6019aa47e04fe91c11df386ddc5bda2178a3f2506c46cdd59b16ef1d21daf81;
    /// @notice `keccak256("SCAAS-PQZ-OP-TRANSFER-MULTI-V1")` (op 7, CTR-PQZ-0026).
    bytes32 internal constant OP_TRANSFER_MULTI = 0x6f6a773a4c94af3a446a226ef43f6f5403d6a00b95de446149f484cc02726b90;
    /// @notice The PQZH proof system id: op 7 built for M ∈ {1, 2, 4} and at most `INLINE_MAX_PQZH` inline credits
    ///         (PQZL: M ∈ {1, 2, 4, 8}, `INLINE_MAX`; CTR-PQZ-0025).
    ///         The zero word at a set without PQZH (`PqzSet.HAS_PQZH` false): never a token's `psid` there.
    bytes32 internal constant PQZH_ID = PqzSet.PQZH_ID;

    uint256 internal constant K_MAX = PqzSet.K_MAX;
    uint256 internal constant INLINE_MAX = 16;
    uint256 internal constant INLINE_MAX_PQZH = 10;
    /// @notice The largest rollover under `0.75 · 2^24` gas, a multiple of 16 (plan 5h D8): the set's `set.toml`
    ///         `roll_max` (`PqzSet.ROLL_MAX`), measured per set as a relayed full transaction and pinned by
    ///         `PqzStatePinGasTest`. Lane headroom: `(ROLL_MAX + 1) · q < 2^64` (`gen_set.py`, `PqzCt.t.sol`).
    uint256 internal constant ROLL_MAX = PqzSet.ROLL_MAX;
    /// @notice A rollover takes entry `i` only at `block ≥ block_i + ROLL_AGE` (D6; owner 2026-10-20: 5 blocks).
    uint64 internal constant ROLL_AGE = 5;
    uint8 internal constant MAT = 1; // `acc` is `accWords`
    uint8 internal constant PREP = 6; // both halves of `accWords` written (bits 2, 4: halves 0, 1)
    uint256 internal constant HALF_WORDS = (PqzCt.ACC_WORDS + 1) / 2; // half 0; half 1 the rest
    /// @dev What `prepareAcc` writes into each `accWords` slot (non-zero). A rollover overwrites every slot with
    ///      `not(packed word)`, never 0 for a reduced `acc` (a TRIVIAL-only `acc` has `u = 0`: its slots are all ones;
    ///      D3, final review I1).
    uint256 internal constant ACC_MARK = 1 << 255;
    uint8 internal constant RECORD = 1; // a debit record's `flags`: written
    /// @notice `proofStore` (group 3h, spec §4, PP-4): calldata only, or also a `PqzDebitProof` event per debit.
    uint8 internal constant NONE = 0;
    uint8 internal constant LOG = 1;
    uint8 internal constant WIDE = 2; // a debit record's `flags`: `w1` written
    /// @dev SAU-0078: the most data of one op blob of a payment with a second auditor, `SSTORE2`'s length field less the STOP
    ///      byte and one more. A length of the code's own, no chain's limit.
    uint256 internal constant PQZ_BLOB_MAX = 65_534;
    uint256 internal constant MAX_TOTAL_SHIELDED = 1 << 62;
    uint256 internal constant VALUE_BOUND = 1 << 64;
    uint256 internal constant HEADER = 640;
    uint256 internal constant OUT_ON = PqzCt.CT + 2 * PqzCt.V; // `u ‖ v_t ‖ v_f ‖ v_a`
    uint256 internal constant OUT_OFF = PqzCt.CT + PqzCt.V;
    uint256 internal constant SEALED = 2 + 40 * 1; // op 1's memo after its clear salt: op 7's encoding, M = 1 (CTR-PQZ-0023)
    uint256 internal constant DISCLOSE = PqzSet.STMT_DISCLOSE;
    /// @notice CTR-PQZ-0040: a sealed opening's parts and its stored form `mlkemCt ‖ x25519Eph ‖ sealedSeed`.
    uint256 internal constant MLKEM_CT = 1568;
    uint256 internal constant SEALED_SEED = 48;
    uint256 internal constant OPEN = MLKEM_CT + 32 + SEALED_SEED;
    /// @notice CTR-PQZ-0041: the skip mark, bit 63 of a pending slot's `block` field.
    uint256 internal constant SKIP = 1 << 63;
    /// @notice `pqzVerifyMode` (spec §3, AV-2): the precompile's verdict, or a verdict signed by the token's verifier UA.
    uint8 internal constant PRECOMPILE = 0;
    uint8 internal constant OFFCHAIN = 1;
    /// @notice `pqzProofCarry` (CTR-PQZ-0082): every transaction of an `OFFCHAIN` token carries its proof (0, `PROOF`, the default), or
    ///         each may leave it out (1), its hash alone in the verdict.
    uint8 internal constant CARRY_HASH = 1;
    /// @notice Spec §5.1 (AV-5): the verifier's typed struct, in the token's domain, purpose `pqz-verdict`.
    bytes32 internal constant VERDICT_TYPEHASH = keccak256(
        "PqzVerdict(address token,uint256 chainId,bytes32 proofSystemId,bytes32 statementHash,bytes32 proofHash,uint32 pqzVerifierEpoch,uint64 validUntil)"
    );

    function $() internal pure returns (PqzStorage storage s) {
        assembly ("memory-safe") { s.slot := _STORAGE }
    }

    // ------------------------------------------------------------------ init

    // ------------------------------------------------------------------ shield (§7.3)

    // ------------------------------------------------------------------ transfer (§7.4)

    /// @notice The statement and every cheap check of a transfer, in the buffer that becomes the precompile input.
    function prepareTransfer(
        Env memory e,
        bytes32[3] memory named,
        IPqzToken.PqzTransferArgs calldata t,
        bytes calldata hint,
        uint256 proofLen
    ) internal view returns (Op memory o, bytes memory buf) {
        _bindMode(e);
        o = _parseTransfer(t, e.mode);
        o.named = named;
        _common(o, e);
        _receiver(o, e);
        buf = _transferBuffer(o, e, t, hint, proofLen);
    }

    /// @dev The mode folded into the binding: direct (binding 0, W-A) and relayed (the envelope's, D15). Round 3t (Fable
    ///      P1-1): direct on an `OFFCHAIN` token, the fee in force too (`TAG_DIRECT_MODE_VF`), so `d` is unique on both forms.
    function _bindMode(Env memory e) internal view {
        PqzStorage storage s = $();
        e.binding = e.binding == 0 && s.pqzVerifyMode == OFFCHAIN
            ? keccak256(abi.encode(TAG_DIRECT_MODE_VF, uint8(e.mode), uint256(s.verifierFee)))
            : keccak256(abi.encode(e.binding == 0 ? TAG_DIRECT_MODE : e.binding, uint8(e.mode)));
    }

    /// @dev Not the sender, except the migration (KV-9: `to == from` from a stale version, the credit in `(from, current)`);
    ///      a stale version pays no one else (KV-8, `StaleKeyVersion`); registered; the named auditor when `auditorOn`
    ///      (`_auditor`), and then neither party is it (F-4). The receiver's key and current version read once (KV-7). No credit cap:
    ///      credits are never refused (plan 5h D7).
    function _receiver(Op memory o, Env memory e) internal view {
        if (o.to == POOL_SINK) revert IPqzPool.PoolSinkReserved(); // PQP-0005: only step 1 pays the sink
        if (o.from == o.to) {
            if (o.kv == o.cur) revert IPqzToken.SelfTransfer();
        } else if (o.kv != o.cur) {
            revert IPqzToken.StaleKeyVersion(o.from, o.kv, o.cur);
        }
        bytes32[] memory side = new bytes32[](1);
        side[0] = o.to;
        _auditor(o, e, side);
        _noAuditorParty(o, o.from);
        _noAuditorParty(o, o.to);
        (o.keyT, o.verT) = _creditKey(e.registry, o.to);
        _distinct(o);
    }

    /// @dev ABS-0001, the auditor a payment (op 1, op 7, op 16) names, before its party checks: the copies off, the three words 0
    ///      (`AuditorForbidden`); on, `PqzAuditorLib.landing` in its order, then the auditor, its key and its version.
    ///      `side`: whose auditor `auditorCheck` 2 asks for (ABS-0015).
    function _auditor(Op memory o, Env memory e, bytes32[] memory side) internal view {
        bytes32[3] memory n = o.named;
        if (o.auditorOn == 0) {
            if (n[0] | n[1] | n[2] != 0) revert IPqzToken.AuditorForbidden();
            return;
        }
        o.keyA = PqzAuditorLib.landing(e.registry, n, o.from, side);
        (o.auditorUA, o.verA) = (n[0], uint64(uint256(n[1])));
    }

    /// @dev KV-9 (Codex #1, F-7): the keys a statement names (`pk_f`, `pk_t` or every leg's, `pk_a`) pairwise distinct, by
    ///      the code hash of their pointers (already read, warm): equal keys under one randomness cancel the masks. Reverts
    ///      `KeyReused` naming the UA of the later key of the pair.
    function _distinct(Op memory o) internal view {
        bool many = o.op != 1; // op 7, op 16: `keys` / `rec`
        uint256 m = many ? o.legs : 1;
        uint256 n = 1 + m + o.auditorOn;
        bytes32[] memory h = new bytes32[](n);
        h[0] = o.keyF.codehash;
        for (uint256 j; j < m; ++j) {
            h[1 + j] = (many ? o.keys[j] : o.keyT).codehash;
        }
        if (o.auditorOn == 1) h[n - 1] = o.keyA.codehash;
        for (uint256 i = 1; i < n; ++i) {
            for (uint256 k; k < i; ++k) {
                if (h[k] == h[i]) {
                    revert IPqzToken.KeyReused(i > m ? o.auditorUA : many ? o.rec[i - 1] : o.to);
                }
            }
        }
    }

    /// @dev F-4 (R0 review 2026-10-25): with the auditor copies on, the payment's auditor (`o.auditorUA`) is neither the sender nor a recipient
    ///      leg — its key under the same randomness as the auditor copy in window 0 would cancel the masks
    ///      (`v − v_a = Δ·(d − d_a) + noise`, public). Every transfer form (op 1, op 7; relayed and direct) checks this.
    function _noAuditorParty(Op memory o, bytes32 ua) internal view {
        if (o.auditorOn == 1 && ua == o.auditorUA) revert IPqzToken.AuditorAsParty(ua);
    }

    /// @dev op 7's randomness groups (CTR-PQZ-0026, R0-1): `⌈M / S_AUD⌉` with the auditor copies (`a = 1`), `⌈M / 4⌉`
    ///      without; leg `j` uses `u_{_groupOf(j, a)}`.
    function _groups(uint256 m, uint256 a) internal pure returns (uint256) {
        return a == 1 ? (m + PqzSet.S_AUD - 1) / PqzSet.S_AUD : (m + 3) / 4;
    }

    function _groupOf(uint256 j, uint256 a) internal pure returns (uint256) {
        return a == 1 ? j / PqzSet.S_AUD : j / 4;
    }

    /// @dev `header ‖ pk_f ‖ pk_t ‖ [pk_a] ‖ T ‖ out`, `out = u ‖ v_t ‖ v_f ‖ [v_a]` (`PqzSet.STMT_TRANSFER` / `STMT_TRANSFER0` bytes);
    ///      on an opening token `out ‖ u_f` (`STMT_TRANSFER_SPLIT` / `STMT_TRANSFER_SPLIT0`, CTR-PQZ-0038).
    function _transferBuffer(
        Op memory o,
        Env memory e,
        IPqzToken.PqzTransferArgs calldata t,
        bytes calldata hint,
        uint256 proofLen
    ) internal view returns (bytes memory buf) {
        _canon(t.u);
        _canon(t.vTo);
        _canon(t.vFrom);
        _canon(t.vAuditor);
        _canon(t.uFrom);
        if (PqzCt.isZero(t.u)) revert IPqzToken.ZeroU();
        if ($().pqzOpening && PqzCt.isZero(t.uFrom)) revert IPqzToken.ZeroU();
        bytes memory c = _total(o, hint);
        uint256 nk = 2 + o.auditorOn;
        o.stLen = HEADER + nk * PqzCt.PK + PqzCt.CT + o.outLen;
        buf = _buffer(1, o.stLen, proofLen);
        _header(buf, o, e);
        _key(buf, HEADER, o.keyF);
        _key(buf, HEADER + PqzCt.PK, o.keyT);
        if (o.auditorOn == 1) _key(buf, HEADER + 2 * PqzCt.PK, o.keyA);
        uint256 off = HEADER + nk * PqzCt.PK;
        _mem(buf, off, c);
        off += PqzCt.CT;
        _cd(buf, off, t.u);
        off += PqzCt.PK;
        _cd(buf, off, t.vTo);
        _cd(buf, off + PqzCt.V, t.vFrom);
        _cd(buf, off + 2 * PqzCt.V, t.vAuditor);
        _cd(buf, off + (2 + o.auditorOn) * PqzCt.V, t.uFrom); // CTR-PQZ-0038: `u_f` appended (empty with the opening off)
    }

    /// @dev The explicit parts' lengths by the disclosure mode: `v_a` or none, the memo exactly on HASH.
    function _parseTransfer(IPqzToken.PqzTransferArgs calldata t, ZetherTypes.TransferMode mode)
        internal
        view
        returns (Op memory o)
    {
        PqzStorage storage s = $();
        if (s.disclosureMode == ZetherTypes.DisclosureMode.COMPACT && mode != ZetherTypes.TransferMode.HASH) {
            revert IPqzToken.TransferEntryDisabled(uint8(s.disclosureMode));
        }
        uint256 memo = mode == ZetherTypes.TransferMode.HASH ? SEALED : 0;
        if (t.sealedMemo.length != memo) revert IPqzToken.BadPayload(t.sealedMemo.length);
        if (t.u.length != PqzCt.PK) revert IPqzToken.BadPayload(t.u.length);
        if (t.vTo.length != PqzCt.V) revert IPqzToken.BadPayload(t.vTo.length);
        if (t.vFrom.length != PqzCt.V) revert IPqzToken.BadPayload(t.vFrom.length);
        uint256 va = t.vAuditor.length;
        if (va != 0 && va != PqzCt.V) revert IPqzToken.BadPayload(va);
        o.outLen = va == 0 ? OUT_OFF : OUT_ON;
        o.auditorOn = va == 0 ? 0 : 1;
        bytes32 oh = _openings(t, s.pqzOpening, va != 0);
        if (s.pqzOpening) o.outLen += PqzCt.PK;
        if (o.auditorOn == 1 && s.auditorMode == ZetherTypes.AuditorMode.NONE) revert IPqzToken.AuditorForbidden();
        if (o.auditorOn == 0 && s.auditorMode == ZetherTypes.AuditorMode.FULL) revert IPqzToken.AuditorRequired();
        o.opTag = OP_TRANSFER;
        o.mode = mode;
        o.op = 1;
        (o.p, o.validUntil, o.shieldIn, o.from) = (t.p, t.validUntilBlock, t.shieldIn, t.fromUA);
        o.kv = t.keyVersion;
        o.to = t.toUA;
        o.ben = t.beneficiaryUA;
        o.salt = t.salt;
        o.ownTag = t.ownTag;
        o.memoHash = _memoHash(memo != 0, t.salt, t.sealedMemo, t.ownTag);
        // CTR-PQZ-0040: the openings under the sender's signature and the verdict, through header word 19
        if (s.pqzOpening) {
            o.memoHash = keccak256(abi.encodePacked(_memoPre(memo != 0, t.salt, t.sealedMemo, t.ownTag), oh));
        }
    }

    /// @dev CTR-PQZ-0038 / -0040, the opening's parts by the token's flag: on an opening token `uFrom` `PK` bytes, `openingTo`
    ///      and (with the auditor copy, `aud`) `openingAuditor` of `MLKEM_CT` and `SEALED_SEED` bytes, else every one empty
    ///      (`BadPayload`); returns `keccak256(O_t ‖ [O_a])` (0 without the opening). Lengths only: the contract cannot
    ///      check an opening, a wrong one is the sender's loss.
    function _openings(IPqzToken.PqzTransferArgs calldata t, bool open, bool aud) internal pure returns (bytes32) {
        if (t.uFrom.length != (open ? PqzCt.PK : 0)) revert IPqzToken.BadPayload(t.uFrom.length);
        bytes memory ot = _toSink(t) ? _sinkOpening(t.openingTo, open) : _opening(t.openingTo, open);
        bytes memory oa = _opening(t.openingAuditor, open && aud);
        return open ? keccak256(bytes.concat(ot, oa)) : bytes32(0);
    }

    /// @dev PQP-0020 (controller call 36): the leg of a hidden deposit's step 1, the one op 1 whose receiver is `POOL_SINK`
    ///      (every other path refuses it, `PoolSinkReserved`). The sink reads no opening: `openingTo` is empty and its place
    ///      in the blob and in the openings' hash is `OPEN` zero bytes, so op-1 readers' offsets stay.
    function _toSink(IPqzToken.PqzTransferArgs calldata t) internal pure returns (bool) {
        return t.toUA == POOL_SINK;
    }

    /// @dev The sink's opening: `x` empty (`BadPayload`), `OPEN` zero bytes on an opening token, else none.
    function _sinkOpening(IPqzToken.PqzOpening calldata x, bool open) internal pure returns (bytes memory) {
        _opening(x, false);
        return new bytes(open ? OPEN : 0);
    }

    /// @dev One opening, present (`mlkemCt ‖ x25519Eph ‖ sealedSeed`, the stored form) or empty.
    function _opening(IPqzToken.PqzOpening calldata x, bool present) internal pure returns (bytes memory) {
        if (!present) {
            if (x.mlkemCt.length != 0 || x.sealedSeed.length != 0 || x.x25519Eph != 0) {
                revert IPqzToken.BadPayload(x.mlkemCt.length);
            }
            return "";
        }
        if (x.mlkemCt.length != MLKEM_CT) revert IPqzToken.BadPayload(x.mlkemCt.length);
        if (x.sealedSeed.length != SEALED_SEED) revert IPqzToken.BadPayload(x.sealedSeed.length);
        return abi.encodePacked(x.mlkemCt, x.x25519Eph, x.sealedSeed);
    }

    /// @dev Group 3h (C3): `memoHash = keccak256(memo ‖ ownTag)`, `memo = salt ‖ sealedMemo` on commit-reveal (HASH), empty
    ///      otherwise (BUNDLE, a burn, a refresh, an unwrap).
    function _memoHash(bool hash, bytes16 salt, bytes calldata sealedMemo, bytes32 ownTag)
        internal
        pure
        returns (bytes32)
    {
        return keccak256(_memoPre(hash, salt, sealedMemo, ownTag));
    }

    /// @dev `memo ‖ ownTag`, the preimage of `_memoHash` (CTR-PQZ-0040 appends `keccak256(O_t ‖ [O_a])` on an opening token).
    function _memoPre(bool hash, bytes16 salt, bytes calldata sealedMemo, bytes32 ownTag)
        internal
        pure
        returns (bytes memory)
    {
        return hash ? abi.encodePacked(salt, sealedMemo, ownTag) : abi.encodePacked(ownTag);
    }

    /// @dev The op blob `R ‖ v_f ‖ tail` with `R = salt ‖ u ‖ v_t ‖ [v_a] ‖ word(toUA)` (plan 5h D1; every `u`, `v` packed,
    ///      P46; group 3h C5: the tail, `_putTail`, `kv` the receiver's version and the auditor's when on),
    ///      the debit (the fee out of `totalShielded`; the token pays it from `SHIELD_POOL`, D19), the credit `(u, v_t)`, the
    ///      entry by mode.
    function _settleTransfer(Op memory o, IPqzToken.PqzTransferArgs calldata t) internal returns (bytes32 ref) {
        (bytes memory blob, uint256 uf, uint256 vf) = _transferBlob(o, t);
        address ptr = SSTORE2.write(blob);
        _debit(o, ptr, uf, vf);
        ref = _sent(o);
        _credit(o.to, o.verT, ptr, 16, 16 + PqzCt.PKP, ref);
        _entry(o, ref, ptr, t.sealedMemo);
        emit IConfidentialToken.ConfidentialTransfer(ref, o.from, o.to, o.ben, o.fee, o.sendCounter, ptr);
    }

    /// @dev The op blob of a transfer and the offsets of the sender's `(u, v_f)` in it: the shared `u` (16) and `v_f`, or on
    ///      an opening token its own `u_f` and `v_f` with the openings after them (CTR-PQZ-0040: `R ‖ P(u_f) ‖ P(v_f) ‖ O_t ‖
    ///      [O_a] ‖ tail`).
    function _transferBlob(Op memory o, IPqzToken.PqzTransferArgs calldata t)
        internal
        view
        returns (bytes memory blob, uint256 uf, uint256 vf)
    {
        // written in ascending order (each pack spills `32 − GROUP` zero bytes past its end; 32 bytes of slack)
        uint256 n = 1 + o.auditorOn;
        bool open = $().pqzOpening;
        uint256 len =
            16 + PqzCt.PKP + PqzCt.VP * (2 + o.auditorOn) + 32 + _tailLen(n) + (open ? PqzCt.PKP + n * OPEN : 0);
        blob = new bytes(len + 32);
        _put(blob, 0, abi.encodePacked(o.salt));
        PqzCt.packCd(blob, 16, t.u);
        PqzCt.packCd(blob, 16 + PqzCt.PKP, t.vTo);
        uint256 q = 16 + PqzCt.PKP + PqzCt.VP;
        if (o.auditorOn == 1) {
            PqzCt.packCd(blob, q, t.vAuditor);
            q += PqzCt.VP;
        }
        _put(blob, q, abi.encode(o.to));
        (uf, vf) = open ? (q + 32, q + 32 + PqzCt.PKP) : (16, q + 32);
        if (open) PqzCt.packCd(blob, uf, t.uFrom);
        PqzCt.packCd(blob, vf, t.vFrom);
        uint256 at = vf + PqzCt.VP;
        if (open) {
            if (!_toSink(t)) _put(blob, at, _opening(t.openingTo, true)); // the sink's: `OPEN` zero bytes (blob zeroed)
            at += OPEN;
            if (o.auditorOn == 1) {
                _put(blob, at, _opening(t.openingAuditor, true));
                at += OPEN;
            }
        }
        uint64[] memory kv = new uint64[](n);
        kv[0] = o.verT;
        if (o.auditorOn == 1) kv[1] = o.verA;
        _putTail(blob, at, o, kv);
        assembly ("memory-safe") { mstore(blob, len) }
    }

    /// @dev `pending[ua][v] ← (blob, uOff, vOff, block)` (D2), `v` the receiver's current version read with its key
    ///      (KV-7); never refused (D7). SAU-0078: an offset past its 16 bits would name other bytes: `BadPayload`.
    function _credit(bytes32 ua, uint64 v, address ptr, uint256 uOff, uint256 vOff, bytes32 ref) internal {
        _offsets(uOff, vOff);
        Account storage b = $().acct[ua][v];
        uint64 i = b.pendingCount;
        b.pending[i] = uint256(uint160(ptr)) << 96 | uOff << 80 | vOff << 64 | block.number;
        b.pendingCount = i + 1;
        emit IPqzToken.Credited(ua, i, v, ref);
    }

    /// @dev Both offsets of a stored `(u, v)` fit the 16 bits they are kept in.
    function _offsets(uint256 uOff, uint256 vOff) internal pure {
        if (uOff > type(uint16).max) revert IPqzToken.BadPayload(uOff);
        if (vOff > type(uint16).max) revert IPqzToken.BadPayload(vOff);
    }

    /// @notice CTR-PQZ-0041: the one reader of a pending slot's `block` field: the creation block and the skip mark (bit 63).
    function slotBlock(uint256 e) internal pure returns (uint64 blk, bool skipped) {
        return (uint64(e & (SKIP - 1)), e & SKIP != 0);
    }

    /// @dev A TRIVIAL entry `(amount, block)` (D18): merged into the tail when that is TRIVIAL, of this block and still
    ///      pending (index `≥ max(floor, rolled)`: never one a same-block debit spent), else appended. A debit proven on
    ///      an earlier block never holds the merged entry in its window. Residual (spec §5.9, accepted): a submitter
    ///      that predicted an entry of its own block and holds it in its window can have the debit reverted by a
    ///      same-block merge before it (`T` changes, the proof fails); wallets use the same-call `shieldIn` instead
    ///      (pinned by `test_trivial_sameBlockResidual`). Only shields write one (fees are public, D19). `payer` and
    ///      `amount` go into the slot's list (PFS-0009); a full list is the one other reason to append.
    function _trivial(bytes32 ua, uint64 v, uint256 amount, bytes32 payer) internal {
        Account storage b = $().acct[ua][v];
        uint64 n = b.pendingCount;
        if (n != 0) {
            uint64 i = n - 1;
            uint256 e = b.pending[i];
            uint64 lo = b.floor > b.rolled ? b.floor : b.rolled;
            (uint64 blk,) = slotBlock(e);
            if (i >= lo && uint16(e >> 64) == 0 && blk == block.number && (e >> 96) + amount < VALUE_BOUND) {
                (bool room, uint256 more) = _payerMerged(ua, v, i, uint16(e >> 80), amount, payer);
                if (room) {
                    b.pending[i] = e + (amount << 96) + (more << 80);
                    emit IConfidentialToken.Shielded(ua, MetaTxLib.seen(payer), amount, i);
                    return;
                }
            }
        }
        b.pending[n] = amount << 96 | block.number;
        b.pendingCount = n + 1;
        _payer(ua, v, n, 0, amount, payer);
        emit IConfidentialToken.Shielded(ua, MetaTxLib.seen(payer), amount, n);
    }

    /// @dev PFS-0009: a merged shield in the list of slot `i`, whose last record is `k`: added to it when it is the same payer's,
    ///      else the next one (`more` 1); no room at 65,536 records.
    function _payerMerged(bytes32 ua, uint64 v, uint64 i, uint256 k, uint256 amount, bytes32 payer)
        private
        returns (bool room, uint256 more)
    {
        ShieldRecord storage r = $().shieldPayers[ua][v][i][k];
        if (r.payer == MetaTxLib.seen(payer) && _payerAt(ua, v, i, k) == payer) {
            r.amount += uint64(amount);
            return (true, 0);
        }
        if (k == type(uint16).max) return (false, 0);
        _payer(ua, v, i, k + 1, amount, payer);
        return (true, 1);
    }

    function _payer(bytes32 ua, uint64 v, uint64 i, uint256 k, uint256 amount, bytes32 payer) private {
        address from = MetaTxLib.seen(payer);
        $().shieldPayers[ua][v][i][k] = ShieldRecord(from, uint64(amount));
        if (from == MetaTxLib.UA_POOL) $().shieldPayerUAs[ua][v][i][k] = payer;
    }

    /// @dev The payer's id in record `k` of slot `i`.
    function _payerAt(bytes32 ua, uint64 v, uint64 i, uint256 k) internal view returns (bytes32) {
        address from = $().shieldPayers[ua][v][i][k].payer;
        return from == MetaTxLib.UA_POOL ? $().shieldPayerUAs[ua][v][i][k] : MetaTxLib.pad(from);
    }

    /// @dev The entry (D11; NONE retired): `entryPtr` = the op blob in both modes (`R` is its data minus the
    ///      trailing `v_f`); commit-reveal (HASH) also keeps the memo, `salt ‖ sealedMemo` (P6g D14). Every caller's `ref` is
    ///      `_sent`'s, a hash over `(from, sendCounter)` whose counter only `_sent` moves, by one and never past `uint64`: one entry
    ///      per `ref`, so writing the pointer alone leaves the rest of its word 0.
    function _entry(Op memory o, bytes32 ref, address ptr, bytes calldata sealedMemo) internal {
        PqzStorage storage s = $();
        s.entryPtr[ref].blob = ptr; // the word was 0: `ref` is new
        if (o.mode == ZetherTypes.TransferMode.HASH) s.memos[ref] = abi.encodePacked(o.salt, sealedMemo);
        if (o.auditorOn == 1) _recordAuditor(ref, o.auditorUA, uint8(uint256(o.named[2])));
    }

    /// @dev ABS-0008, an audited entry. A list auditor (on a token created with bit 32 only): its UA, and the flag when it is not
    ///      0. The shared auditor, also one with an entry: `_recordShared` at the current epoch.
    function _recordAuditor(bytes32 ref, bytes32 ua, uint8 check) internal {
        PqzStorage storage s = $();
        if (ua == s.auditorUA) return _recordShared(ref, s.auditorEpoch, check);
        s.entryAuditorUA[ref] = ua;
        if (check != 0) s.entryAuditorMeta[ref] = AuditorMeta(0, check, false);
    }

    /// @dev ABS-0008, an entry of the shared auditor of `epoch` (a pool payout's too, ABS-0009): on a token created with bit 32
    ///      `(shared, check, epoch)` always; on any other the flag and the epoch, unwritten when both are 0.
    function _recordShared(bytes32 ref, uint32 epoch, uint8 check) internal {
        PqzStorage storage s = $();
        bool list = s.auditorList;
        if (list || epoch != 0 || check != 0) s.entryAuditorMeta[ref] = AuditorMeta(epoch, check, list);
    }

    /// @notice The recorded auditor of `ref` (ABS-0008, CTR-PQZ-0043): the list auditor's UA, else the shared line's of the
    ///         recorded epoch. An unknown or opt-out `ref` answers epoch 0's; the caller checks the entry.
    function auditorUAOf(bytes32 ref) internal view returns (bytes32 ua) {
        PqzStorage storage s = $();
        ua = s.entryAuditorUA[ref];
        if (ua == 0) ua = auditorAt(s.entryAuditorMeta[ref].epoch);
    }

    /// @notice The shared auditor of epoch `e` (CTR-PQZ-0043): the current one for the current epoch, the history's otherwise (also
    ///         the pool's step-A record's, PQP-0028).
    function auditorAt(uint32 e) internal view returns (bytes32) {
        PqzStorage storage s = $();
        return e == s.auditorEpoch ? s.auditorUA : s.auditorUAs[e];
    }

    // ------------------------------------------------------------------ multi-recipient transfer (op 7, CTR-PQZ-0026)

    /// @notice The op 7 statement and every cheap check, in the precompile buffer.
    function prepareMulti(
        Env memory e,
        bytes32[3] memory named,
        IPqzToken.PqzMultiArgs calldata t,
        bytes calldata hint,
        uint256 proofLen
    ) internal view returns (Op memory o, bytes memory buf) {
        if ($().pqzOpening) revert IPqzToken.OpUnsupported(); // CTR-PQZ-0039: no op 7 on an opening token
        _bindMode(e);
        o = _parseMulti(t, e.mode);
        o.named = named;
        _common(o, e);
        // the header's public fee `txFee + verifierFee + M · decoyFee` (owner 2026-10-20; round 3t): the proof binds the
        // sender's `decoyFee` with the envelope's signature relayed and the binding word's `verifierFee` direct (Fable P1-1)
        uint256 d = t.decoyFee;
        uint256 dMin = $().minDecoyFee;
        if (d < dMin || d >= VALUE_BOUND) revert IPqzToken.DecoyFeeOutOfRange(d, dMin);
        o.decoyFee = d;
        o.fee += o.legs * d;
        if (o.fee >= VALUE_BOUND) revert IPqzToken.AmountOutOfRange(o.fee, VALUE_BOUND);
        _legs(o, e);
        buf = _multiBuffer(o, e, t, hint, proofLen);
    }

    /// @dev `M` in the id's built set, the auditor copies on every leg or none, the groups, the parts' lengths, the auditor
    ///      mode, the memo on HASH.
    function _parseMulti(IPqzToken.PqzMultiArgs calldata t, ZetherTypes.TransferMode mode)
        internal
        view
        returns (Op memory o)
    {
        PqzStorage storage s = $();
        if (s.disclosureMode == ZetherTypes.DisclosureMode.COMPACT && mode != ZetherTypes.TransferMode.HASH) {
            revert IPqzToken.TransferEntryDisabled(uint8(s.disclosureMode));
        }
        uint256 m = t.legs.length;
        if (!(m == 1 || m == 2 || m == 4 || (m == 8 && s.psid != PQZH_ID))) revert IPqzToken.BadRecipientCount(m);
        o.legs = m;
        o.opTag = OP_TRANSFER_MULTI;
        o.mode = mode;
        o.op = 7;
        uint256 memo = mode == ZetherTypes.TransferMode.HASH ? 2 + 40 * m : 0;
        if (t.sealedMemo.length != memo) revert IPqzToken.BadPayload(t.sealedMemo.length);
        uint256 a = t.legs[0].vAuditor.length == 0 ? 0 : 1;
        o.rec = new bytes32[](m);
        for (uint256 j; j < m; ++j) {
            IPqzToken.PqzLeg calldata l = t.legs[j];
            if (l.v.length != PqzCt.V) revert IPqzToken.BadPayload(l.v.length);
            if (l.vAuditor.length != a * PqzCt.V) revert IPqzToken.BadPayload(l.vAuditor.length);
            o.rec[j] = l.ua;
        }
        o.groups = _groups(m, a);
        if (t.u.length != o.groups) revert IPqzToken.BadPayload(t.u.length);
        for (uint256 g; g < o.groups; ++g) {
            if (t.u[g].length != PqzCt.PK) revert IPqzToken.BadPayload(t.u[g].length);
        }
        if (t.vFrom.length != PqzCt.V) revert IPqzToken.BadPayload(t.vFrom.length);
        o.auditorOn = a;
        if (a == 1 && s.auditorMode == ZetherTypes.AuditorMode.NONE) revert IPqzToken.AuditorForbidden();
        if (a == 0 && s.auditorMode == ZetherTypes.AuditorMode.FULL) revert IPqzToken.AuditorRequired();
        o.outLen = PqzCt.PK * o.groups + PqzCt.V * (m * (1 + a) + 1);
        (o.p, o.validUntil, o.shieldIn, o.from) = (t.p, t.validUntilBlock, t.shieldIn, t.fromUA);
        o.kv = t.keyVersion;
        o.ben = t.beneficiaryUA;
        o.salt = t.salt;
        o.to = keccak256(abi.encodePacked(o.rec)); // recipientsHash, header word 192
        o.ownTag = t.ownTag;
        o.memoHash = _memoHash(memo != 0, t.salt, t.sealedMemo, t.ownTag);
    }

    /// @dev Every leg: not the sender (at any version), pairwise distinct, a PQZ holder (its key and current version, read
    ///      once, KV-7); a stale version pays no one (KV-8); the named auditor when `auditorOn` (`_auditor`), and then neither the
    ///      sender nor a leg is it (F-4, `_noAuditorParty`); the statement's keys pairwise distinct (KV-9).
    function _legs(Op memory o, Env memory e) internal view {
        uint256 m = o.legs;
        o.keys = new address[](m);
        o.vers = new uint64[](m);
        _auditor(o, e, o.rec);
        _noAuditorParty(o, o.from);
        for (uint256 j; j < m; ++j) {
            bytes32 ua = o.rec[j];
            if (ua == POOL_SINK) revert IPqzPool.PoolSinkReserved(); // PQP-0005
            if (ua == o.from) revert IPqzToken.SelfTransfer();
            _noAuditorParty(o, ua);
            for (uint256 k; k < j; ++k) {
                if (o.rec[k] == ua) revert IPqzToken.DuplicateRecipient(ua);
            }
            (o.keys[j], o.vers[j]) = _creditKey(e.registry, ua);
        }
        if (o.kv != o.cur) revert IPqzToken.StaleKeyVersion(o.from, o.kv, o.cur);
        _distinct(o);
    }

    /// @dev `header ‖ pk_f ‖ pk_0 … pk_{M−1} ‖ [pk_a] ‖ T ‖ out` (header word 192 `recipientsHash`, 320 `M`),
    ///      `out = u_0 … u_{G−1} ‖ v_0 … v_{M−1} ‖ v_f ‖ [v_{a,0} … v_{a,M−1}]`.
    function _multiBuffer(
        Op memory o,
        Env memory e,
        IPqzToken.PqzMultiArgs calldata t,
        bytes calldata hint,
        uint256 proofLen
    ) internal view returns (bytes memory buf) {
        for (uint256 g; g < o.groups; ++g) {
            _canon(t.u[g]);
        }
        for (uint256 j; j < o.legs; ++j) {
            IPqzToken.PqzLeg calldata l = t.legs[j];
            _canon(l.v);
            _canon(l.vAuditor);
        }
        _canon(t.vFrom);
        for (uint256 g; g < o.groups; ++g) {
            if (PqzCt.isZero(t.u[g])) revert IPqzToken.ZeroU();
        }
        bytes memory c = _total(o, hint);
        uint256 nk = 1 + o.legs + o.auditorOn;
        o.stLen = HEADER + nk * PqzCt.PK + PqzCt.CT + o.outLen;
        buf = _buffer(7, o.stLen, proofLen);
        _header(buf, o, e);
        _mem(buf, 320, abi.encode(o.legs));
        _key(buf, HEADER, o.keyF);
        for (uint256 j; j < o.legs; ++j) {
            _key(buf, HEADER + (1 + j) * PqzCt.PK, o.keys[j]);
        }
        if (o.auditorOn == 1) _key(buf, HEADER + (1 + o.legs) * PqzCt.PK, o.keyA);
        uint256 off = HEADER + nk * PqzCt.PK;
        _mem(buf, off, c);
        off += PqzCt.CT;
        for (uint256 g; g < o.groups; ++g) {
            _cd(buf, off + PqzCt.PK * g, t.u[g]);
        }
        off += PqzCt.PK * o.groups;
        for (uint256 j; j < o.legs; ++j) {
            IPqzToken.PqzLeg calldata l = t.legs[j];
            _cd(buf, off + PqzCt.V * j, l.v);
            _cd(buf, off + PqzCt.V * (o.legs + 1 + j), l.vAuditor);
        }
        _cd(buf, off + PqzCt.V * o.legs, t.vFrom);
    }

    /// @dev The op blob `R ‖ v_f`, the debit (the fee `txFee + M · decoyFee` out of `totalShielded`; the token pays it
    ///      from `SHIELD_POOL`, D19), a credit per leg, the entry by mode.
    function _settleMulti(Op memory o, IPqzToken.PqzMultiArgs calldata t) internal returns (bytes32 ref) {
        bytes memory blob = _bundleMulti(o, t);
        address ptr = SSTORE2.write(blob);
        _debit(o, ptr, 16, blob.length - _tailLen(o.legs + o.auditorOn) - PqzCt.VP); // op 7: never an opening token
        ref = _sent(o);
        _creditLegs(o, ref, ptr);
        _entry(o, ref, ptr, t.sealedMemo);
        emit IConfidentialToken.ConfidentialTransferMulti(
            ref, o.from, o.ben, o.fee, o.sendCounter, o.rec, uint8(o.mode), ptr
        );
    }

    /// @dev `pending[UA_j] ← (u_{g(j)}, v_j)` of the blob (packed offsets, `g` = `_groupOf`), in leg order.
    function _creditLegs(Op memory o, bytes32 ref, address ptr) internal {
        uint256 us = 16 + PqzCt.PKP * o.groups;
        uint256 ls = 32 + PqzCt.VP * (1 + o.auditorOn);
        for (uint256 j; j < o.legs; ++j) {
            _credit(o.rec[j], o.vers[j], ptr, 16 + PqzCt.PKP * _groupOf(j, o.auditorOn), us + ls * j, ref);
        }
    }

    /// @dev The op blob `R ‖ v_f ‖ tail`, `R = salt ‖ u_0 … u_{G−1} ‖ (v_j ‖ [v_{a,j}] ‖ word(UA_j))_{j<M}` — for `M = 1`
    ///      the single transfer's bundle exactly (CTR-PQZ-0026); the tail (group 3h C5, `_putTail`), `kv` every leg's
    ///      version in leg order, then the auditor's. Every `u`, `v` packed (P46), written in ascending order (each pack
    ///      spills `32 − GROUP` zero bytes past its end; 32 bytes of slack).
    function _bundleMulti(Op memory o, IPqzToken.PqzMultiArgs calldata t) internal pure returns (bytes memory r) {
        uint256 m = o.legs;
        uint256 ps = PqzCt.PKP * o.groups; // in the blob
        uint256 ls = 32 + PqzCt.VP * (1 + o.auditorOn);
        uint256 len = 16 + ps + ls * m + PqzCt.VP + _tailLen(m + o.auditorOn);
        r = new bytes(len + 32);
        _put(r, 0, abi.encodePacked(o.salt));
        for (uint256 g; g < o.groups; ++g) {
            PqzCt.packCd(r, 16 + PqzCt.PKP * g, t.u[g]);
        }
        for (uint256 j; j < m; ++j) {
            uint256 d = 16 + ps + ls * j;
            IPqzToken.PqzLeg calldata l = t.legs[j];
            PqzCt.packCd(r, d, l.v);
            if (o.auditorOn == 1) PqzCt.packCd(r, d + PqzCt.VP, l.vAuditor);
            _put(r, d + ls - 32, abi.encode(l.ua));
        }
        PqzCt.packCd(r, 16 + ps + ls * m, t.vFrom);
        uint64[] memory kv = new uint64[](m + o.auditorOn);
        for (uint256 j; j < m; ++j) {
            kv[j] = o.vers[j];
        }
        if (o.auditorOn == 1) kv[m] = o.verA;
        _putTail(r, 16 + ps + ls * m + PqzCt.VP, o, kv);
        assembly ("memory-safe") { mstore(r, len) }
    }

    function _put(bytes memory r, uint256 off, bytes memory x) internal pure {
        assembly ("memory-safe") { mcopy(add(add(r, 32), off), add(x, 32), mload(x)) }
    }

    // ------------------------------------------------------------------ burn and refresh (§7.5)

    /// @dev The op blob `u' ‖ v_f ‖ tail` (D1; packed, P46; group 3h C5: `ownTag ‖ u8(0)`, no credited key), the debit
    ///      (the amount and the fee out of `totalShielded`; the token moves both from `SHIELD_POOL`, D19).
    function _settleBurn(Op memory o, IPqzToken.PqzBurnArgs calldata x) internal {
        uint256 len = PqzCt.CTP + _tailLen(0);
        bytes memory b = new bytes(len + 32);
        PqzCt.packCd(b, 0, x.u);
        PqzCt.packCd(b, PqzCt.PKP, x.vFrom);
        _putTail(b, PqzCt.CTP, o, new uint64[](0));
        assembly ("memory-safe") { mstore(b, len) }
        address ptr = SSTORE2.write(b);
        _debit(o, ptr, 0, PqzCt.PKP);
        _sent(o);
        emit IConfidentialToken.Unshielded(o.from, o.amount, o.recipient, ptr);
    }

    /// @dev PQP-0005: `POOL_SINK` is no payee of an unshield or an unwrap.
    function _notSink(bytes32 to) internal pure {
        if (to == POOL_SINK) revert IPqzPool.PoolSinkReserved();
    }

    function prepareBurn(Env memory e, IPqzToken.PqzBurnArgs calldata b, bytes calldata hint, uint256 proofLen)
        internal
        view
        returns (Op memory o, bytes memory buf)
    {
        PqzStorage storage s = $();
        if (b.u.length != PqzCt.PK) revert IPqzToken.BadPayload(b.u.length);
        if (b.vFrom.length != PqzCt.V) revert IPqzToken.BadPayload(b.vFrom.length);
        if (e.amount == 0) {
            if (e.recipient != 0) revert IPqzToken.RefreshRecipient(e.recipient);
            o.opTag = OP_REFRESH;
        } else {
            if (e.amount > s.maxShielded) revert IPqzToken.AmountOutOfRange(e.amount, s.maxShielded);
            if (e.recipient == 0) revert IPqzToken.ZeroRecipient();
            _notSink(e.recipient);
            // D19: the pools are no payees (the unshield pays from `SHIELD_POOL`, the unwrap from a leg)
            if (e.recipient == MetaTxLib.pad(MetaTxLib.SHIELD_POOL)) revert IUALedger.ShieldPoolNotPayable();
            if (e.recipient == MetaTxLib.pad(MetaTxLib.UA_POOL)) revert IUALedger.UAPoolNotPayable();
            o.opTag = OP_BURN;
        }
        o.op = 2;
        o.amount = e.amount;
        o.recipient = e.recipient;
        (o.p, o.validUntil, o.shieldIn, o.from) = (b.p, b.validUntilBlock, b.shieldIn, b.fromUA);
        o.kv = b.keyVersion;
        o.ben = b.beneficiaryUA;
        o.ownTag = b.ownTag;
        o.memoHash = _memoHash(false, 0, msg.data[0:0], b.ownTag);
        _common(o, e);
        // KV-8: a stale version only refreshes (no amount leaves it to anyone)
        if (o.kv != o.cur && e.amount != 0) revert IPqzToken.StaleKeyVersion(o.from, o.kv, o.cur);
        buf = _burnBuffer(o, e, b, hint, proofLen);
    }

    /// @dev `header ‖ pk_f ‖ T ‖ u' ‖ v_f` (`PqzSet.STMT_BURN` bytes).
    function _burnBuffer(
        Op memory o,
        Env memory e,
        IPqzToken.PqzBurnArgs calldata b,
        bytes calldata hint,
        uint256 proofLen
    ) internal view returns (bytes memory buf) {
        _canon(b.u);
        _canon(b.vFrom);
        if (PqzCt.isZero(b.u)) revert IPqzToken.ZeroU();
        bytes memory c = _total(o, hint);
        o.stLen = HEADER + PqzCt.PK + 2 * PqzCt.CT;
        buf = _buffer(2, o.stLen, proofLen);
        _header(buf, o, e);
        _key(buf, HEADER, o.keyF);
        _mem(buf, HEADER + PqzCt.PK, c);
        _cd(buf, HEADER + PqzCt.PK + PqzCt.CT, b.u);
        _cd(buf, HEADER + 2 * PqzCt.PK + PqzCt.CT, b.vFrom);
    }

    // ------------------------------------------------------------------ rollover (§7.6)

    // ------------------------------------------------------------------ disclosure (§7.9, P6g D11)

    /// @notice The disclosure statement (`PqzSet.STMT_DISCLOSE` bytes) of leg `j` of `entryRef` for `kind` (0 `SENDER_S`, 1 `RECEIVER_X`,
    ///         2 `AUDITOR`) in its precompile buffer (CTR-PQZ-0014, CTR-PQZ-0026; a single entry is leg 0): `u_{g(j)}` and
    ///         `v_j` (or `v_{a,j}`), the key of `UA_j` (or the auditor), all read from the entry's op blob (D11; `u`, `v`
    ///         expanded from the packed blob into the statement). Reverts
    ///         on an unknown entry, no leg `j`, `kind > 2`, `AUDITOR` without the copies, `amount ≥ 2^64`. Group 3g (KV-11):
    ///         `keyVersion` selects which registered key of the owner the opening is checked against (`pqzKeyAt`; not stored:
    ///         `KeyVersionUnknown`; the mode's key check); it does not attest which version the leg was encrypted for.
    function disclosureBuffer(
        bytes32 ref,
        uint256 j,
        uint256 amount,
        uint8 kind,
        uint64 keyVersion,
        Env memory e,
        uint256 proofLen
    ) internal view returns (bytes memory buf) {
        // CTR-PQZ-0014's Change: one kind, `SENDER_S`, on an opening token (no disclosure path applies `s` to a leg)
        if (kind != 0 && kind <= 2 && $().pqzOpening) revert IPqzToken.OpUnsupported();
        (bytes memory bundle, uint256 uOff, uint256 vOff, bytes32 owner, uint256 w) = _discLeg(ref, j, amount, kind);
        buf = _buffer(kind == 0 ? 4 : 5, DISCLOSE, proofLen);
        // the kind word `OpeningKind + 256·w` (R0-1, pqz-stmt DW_KIND): w the auditor copy's coefficient window, for AUDITOR
        // (the entry has the copies); 0 for SENDER_S / RECEIVER_X
        _discHead(buf, ref, amount, uint256(kind) + (kind == 2 ? 256 * w : 0), e);
        _key(buf, 288, _discKey(e.registry, owner, keyVersion));
        _discCt(buf, bundle, uOff, vOff);
    }

    /// @dev Leg `j` of `ref`: the bytes that hold it, its offsets, its owner and the window of its auditor copy (`j mod S_AUD`).
    ///      A taxed entry is told by its record before any shape is read from a length (PTX-0034).
    function _discLeg(bytes32 ref, uint256 j, uint256 amount, uint8 kind)
        internal
        view
        returns (bytes memory bundle, uint256 uOff, uint256 vOff, bytes32 owner, uint256 w)
    {
        TaxedBlob memory t = $().taxedBlobs[$().entryPtr[ref].blob].w;
        if (t.part & PART == 1) {
            if (kind > 2 || amount >= VALUE_BOUND) revert IPqzToken.BadPayload(kind);
            return _taxedLeg(t, ref, j, kind);
        }
        bundle = _bundleOf(ref);
        if (kind > 2 || amount >= VALUE_BOUND) revert IPqzToken.BadPayload(bundle.length);
        (uOff, vOff, owner) = _legOf(bundle, ref, j, kind);
        w = j % PqzSet.S_AUD;
    }

    /// @dev PTX-0034's offsets: legs 0 (the payee) and 1 (the tax account) in the main blob, leg 2 (the fee payee) in the fee blob,
    ///      or after them in the main blob of a pool payout that shares their group (PPX-0043); the auditor copy's window is the
    ///      leg's index in its group (0, 1, then 0 or 2). `BadPayload` for a leg or a copy the entry lacks.
    function _taxedLeg(TaxedBlob memory t, bytes32 ref, uint256 j, uint8 kind)
        internal
        view
        returns (bytes memory bundle, uint256 uOff, uint256 vOff, bytes32 owner, uint256 w)
    {
        if (j > 2 || (j == 2 && !t.feeLeg) || (kind == 2 && !t.auditorOn)) revert IPqzToken.BadPayload(j);
        uint256 ls = 32 + PqzCt.VP * (t.auditorOn ? 2 : 1);
        bool apart = j == 2 && t.part & PART_FEE_SHARED == 0;
        (w, uOff) = apart ? (0, 0) : (j, 16);
        vOff = uOff + PqzCt.PKP + ls * w;
        bundle = SSTORE2.read(apart ? t.other : $().entryPtr[ref].blob, 0, vOff + ls);
        assembly ("memory-safe") { owner := mload(add(bundle, add(vOff, ls))) }
        if (kind == 2) (vOff, owner) = (vOff + PqzCt.VP, auditorUAOf(ref));
    }

    /// @dev `R` of the entry's op blob (`UnknownEntry` without one).
    function _bundleOf(bytes32 ref) internal view returns (bytes memory) {
        address ptr = $().entryPtr[ref].blob;
        if (ptr == address(0)) revert IPqzToken.UnknownEntry(ref);
        return rOf(ptr);
    }

    /// @dev The leg's `u ‖ v` from the packed bundle into the statement after the key, expanded to 64-bit lanes.
    function _discCt(bytes memory buf, bytes memory bundle, uint256 uOff, uint256 vOff) internal pure {
        (uint256 off, uint256 pkp, uint256 vp) = (288 + PqzCt.PK, PqzCt.PKP, PqzCt.VP);
        uint256 d;
        assembly ("memory-safe") {
            d := add(add(buf, 37), off)
            mcopy(d, add(add(bundle, 32), uOff), pkp)
            mcopy(add(d, pkp), add(add(bundle, 32), vOff), vp)
        }
        PqzCt.expandAt(d, PqzCt.CT / 32);
    }

    /// @dev The key of `(owner, keyVersion)` a disclosure checks against: `KeyVersionUnknown` when no such version is
    ///      stored, else the mode's check (`_keyAt`).
    function _discKey(address registry, bytes32 owner, uint64 keyVersion) internal view returns (address) {
        (address p,) = _keyAtOf(registry, owner, keyVersion);
        if (p == address(0)) revert IPqzToken.KeyVersionUnknown(owner, keyVersion);
        return _keyAt(registry, owner, keyVersion);
    }

    /// @dev Leg `j` of a (packed) bundle: the offsets of `u_{g(j)}` (`_groupOf`) and of `v_j` (`v_{a,j}` for `AUDITOR`),
    ///      its owner (for `AUDITOR` the entry's recorded auditor, ABS-0008).
    function _legOf(bytes memory bundle, bytes32 ref, uint256 j, uint8 kind)
        internal
        view
        returns (uint256 uOff, uint256 vOff, bytes32 owner)
    {
        uint256 bl = bundle.length;
        (uint256 g, uint256 m, uint256 a) = _bundleShape(bl);
        if (j >= m || (kind == 2 && a == 0)) revert IPqzToken.BadPayload(bl);
        uint256 ls = 32 + PqzCt.VP * (1 + a);
        uint256 leg = 16 + PqzCt.PKP * g + ls * j;
        uOff = 16 + PqzCt.PKP * _groupOf(j, a);
        vOff = kind == 2 ? leg + PqzCt.VP : leg;
        assembly ("memory-safe") { owner := mload(add(add(bundle, 32), sub(add(leg, ls), 32))) }
        if (kind == 2) owner = auditorUAOf(ref);
    }

    /// @dev `(G, M, auditorOn)` of a bundle `salt ‖ u_0 … u_{G−1} ‖ (v_j ‖ [v_{a,j}] ‖ UA_j)_{j<M}` from its length:
    ///      unique for every `M` ≤ 8 (the packed legs take < `PKP` bytes; `G` = `_groups(M, a)`; test
    ///      `PqzMultiTest.test_bundleShape_unique` at every set), else `BadPayload`.
    function _bundleShape(uint256 bl) internal pure returns (uint256 g, uint256 m, uint256 a) {
        if (bl < 16 + PqzCt.PKP) revert IPqzToken.BadPayload(bl);
        g = (bl - 16) / PqzCt.PKP;
        uint256 rem = bl - 16 - PqzCt.PKP * g;
        for (uint256 i; i < 2; ++i) {
            a = 1 - i;
            uint256 ls = 32 + PqzCt.VP * (1 + a);
            m = rem / ls;
            if (m != 0 && m <= 8 && rem == ls * m && _groups(m, a) == g) return (g, m, a);
        }
        revert IPqzToken.BadPayload(bl);
    }

    function _discHead(bytes memory buf, bytes32 ref, uint256 amount, uint256 kindWord, Env memory e) internal view {
        uint256 kind = kindWord & 0xff;
        bytes32 tag = kind == 0 ? OP_DS : kind == 1 ? OP_DR : OP_DA;
        _mem(
            buf,
            0,
            abi.encode(tag, $().psid, block.chainid, e.chainUid, address(this), e.registry, ref, amount, kindWord)
        );
    }

    /// @notice `keccak256(R)` of the entry, `R` the packed bytes of its op blob (P46), 0 if none.
    function ciphertextHash(bytes32 ref) internal view returns (bytes32 h) {
        address p = $().entryPtr[ref].blob;
        if (p != address(0)) h = keccak256(rOf(p));
    }

    /// @notice `R` of an op blob: its (packed) data before the packed `v_f` and the tail (D1, D11; group 3h C5): the blob is
    ///         `R ‖ P(v_f) ‖ ownTag(32) ‖ kv(8·n) ‖ [origin] ‖ u8(n)`, read from its last byte. With `_vfOf`, `_tailLen` and `_putTail` the
    ///         one place that reads or writes the tail (the `_debit` call sites, `transferEntry`, `transferCiphertextHash`,
    ///         disclosure and the views).
    function rOf(address ptr) internal view returns (bytes memory r) {
        uint256 len = ptr.code.length - 1;
        uint256 n;
        uint256 kind; // the origin's, where `n` is not 0
        assembly ("memory-safe") {
            extcodecopy(ptr, 30, sub(len, 1), 2) // the last two data bytes into the low bytes of word 0 (scratch)
            n := byte(31, mload(0))
            kind := byte(30, mload(0))
        }
        if (n != 0 && kind == ORIGIN_POOL) len -= 24; // its origin is that much longer
        // an opening token's transfer blob: `P(u_f)` before `P(v_f)` is no part of `R` (CTR-PQZ-0040; a burn has `n = 0`)
        r = new bytes(_vfOf(len, n) - ($().pqzOpening && n != 0 ? PqzCt.PKP : 0));
        assembly ("memory-safe") { extcodecopy(ptr, add(r, 32), 1, mload(r)) }
    }

    /// @dev PFS-0003: the kind of a blob's origin, the byte before the count: a payment from a balance, whose body is `fromUA(32) ‖
    ///      be8(sendCounter)`, the counter before its increment; a pool payout, whose body is the nullifier's two words.
    uint8 internal constant ORIGIN_BALANCE = 1;
    uint8 internal constant ORIGIN_POOL = 2;

    /// @dev The tail's bytes for `n` key versions: `ownTag(32) ‖ kv(8·n) ‖ u8(n)`, and before the count, where it is not 0, the
    ///      origin of a payment from a balance (41).
    function _tailLen(uint256 n) internal pure returns (uint256) {
        return 33 + 8 * n + (n == 0 ? 0 : 41);
    }

    /// @dev PFS-0003: the origin of `o`'s blobs, from which a payee recomputes `entryRefOf`.
    function _origin(Op memory o) internal pure returns (bytes memory) {
        return abi.encodePacked(o.from, o.sendCounter, ORIGIN_BALANCE);
    }

    /// @dev The offset of `P(v_f)` in an op blob of `len` data bytes whose tail holds `n` versions; on an opening token the
    ///      `n` openings sit between them (CTR-PQZ-0040: one per reader, the recipient and the auditor).
    function _vfOf(uint256 len, uint256 n) internal view returns (uint256) {
        return len - _tailLen(n) - PqzCt.VP - ($().pqzOpening ? n * OPEN : 0);
    }

    /// @dev Writes the tail at `at` of a blob being built: `ownTag ‖ be64(kv[0]) … ‖ [origin] ‖ u8(n)` (`n ≤ 9`), the origin
    ///      `_origin`'s bytes, packed with the rest in one step.
    function _putTail(bytes memory blob, uint256 at, Op memory o, uint64[] memory kv) internal pure {
        bytes memory t = abi.encodePacked(o.ownTag);
        for (uint256 i; i < kv.length; ++i) {
            t = bytes.concat(t, bytes8(kv[i]));
        }
        _put(
            blob,
            at,
            kv.length == 0
                ? bytes.concat(t, bytes1(0))
                : abi.encodePacked(t, o.from, o.sendCounter, ORIGIN_BALANCE, uint8(kv.length))
        );
    }

    /// @notice The precompile's verdict on a buffer with its proof already in place (views; disclosure).
    function verdict(address pqz, bytes memory buf) internal view returns (bool ok) {
        bool failed;
        assembly ("memory-safe") {
            mstore(0, 0)
            let r := staticcall(gas(), pqz, add(buf, 32), mload(buf), 0, 0x20)
            failed := or(iszero(r), iszero(eq(returndatasize(), 0x20)))
            ok := eq(mload(0), 1)
        }
        // C2-6: the precompile answers 0 for a rejected proof or a malformed input; a failed call (out of gas, no
        // schedule, input over MAX_INPUT) is no verdict: whoever sets the gas must not choose the answer.
        if (failed) revert UAKinds.UAVerifyGas();
    }

    // ------------------------------------------------------------------ statement views (by DELEGATECALL)

    /// @dev `mtxConfidentialTransfer`'s form: BUNDLE on a BUNDLE token, commit-reveal (HASH) on a COMPACT one.
    function _defaultMode() internal view returns (ZetherTypes.TransferMode) {
        return $().disclosureMode == ZetherTypes.DisclosureMode.COMPACT
            ? ZetherTypes.TransferMode.HASH
            : ZetherTypes.TransferMode.BUNDLE;
    }

    /// @dev The statement bytes of a precompile buffer (the 5-byte prefix and the empty proof dropped).
    function _stmtOf(bytes memory buf) internal pure returns (bytes memory st) {
        st = new bytes(buf.length - 5);
        assembly ("memory-safe") { mcopy(add(st, 32), add(buf, 37), mload(st)) }
    }

    // ------------------------------------------------------------------ shared steps

    /// @dev Expiry, `shieldIn` within the cap, the sender registered (its key), the beneficiary registered or 0 and the
    ///      fee, the verifier fee on `OFFCHAIN` (round 3t), the counter.
    function _common(Op memory o, Env memory e) internal view {
        PqzStorage storage s = $();
        if (block.number > o.validUntil) revert IPqzToken.Expired(o.validUntil);
        uint256 room = s.maxShielded - s.totalShielded;
        if (o.shieldIn > room) revert IPqzToken.AmountOutOfRange(o.shieldIn, room);
        o.registry = e.registry;
        o.chainUid = e.chainUid;
        o.domainSeparator = e.domainSeparator;
        o.keyF = _debitKey(o, e.registry);
        if (o.ben != 0) {
            if (o.ben == POOL_SINK) revert IPqzPool.PoolSinkReserved(); // PQP-0005: no fee to the sink
            // C0-7 (owner option (1)): any registered UA-ledger receiver; the fee is a public credit, no PQZ key needed
            if (IUARegistry(e.registry).kindOf(o.ben) == 0) revert IPqzToken.AccountNotRegistered(o.ben);
            o.fee = s.confidentialFee;
        }
        // round 3t (CTR-PQZ-0036, spec §5.1): the verifier fee in the word, once per op; slot 20 on this branch only (I-V2).
        // `< 2^64` with `txFee` by the init row (the cap); op 7 keeps its own check after `M · d`.
        if (s.pqzVerifyMode == OFFCHAIN) {
            o.verifierFee = s.verifierFee;
            o.fee += o.verifierFee;
        }
        o.sendCounter = s.sendCounter[o.from];
    }

    /// @dev KV-8, the capture-once debit: the sender's current version and key from one `pqzKeyOf`, and, for a stale
    ///      `keyVersion`, that version's from `pqzKeyAt`; the key passes the mode's check (PRECOMPILE: proven and
    ///      `PqzCt.PK + 1` bytes of code, else `AccountNotRegistered`). `keyVersion` above current: `KeyVersionUnknown` (no
    ///      credited state). `T` and the settled account are `acct[from][keyVersion]`'s only (`_total`, `_debit`).
    function _debitKey(Op memory o, address registry) internal view returns (address ptr) {
        bool proven;
        (o.cur, ptr, proven) = _keyOf(registry, o.from);
        if (o.kv > o.cur) revert IPqzToken.KeyVersionUnknown(o.from, o.kv);
        if (o.kv != o.cur) (ptr, proven) = _keyAtOf(registry, o.from, o.kv);
        if (!_usable(proven, ptr)) revert IPqzToken.AccountNotRegistered(o.from);
    }

    /// @dev `T = acc ± Σ pending[min(p, rolled) .. max(p, rolled)) + Trivial(digits(shieldIn))`, everything read from
    ///      state (plan 5h D5): `acc` from the reference or the slots (the hint replaces the slots when it hashes to
    ///      `accHash`), each credit from its blob, each TRIVIAL entry `Trivial(digits(amount))`; `p ∈ [floor,
    ///      pendingCount]`, `|p − rolled| ≤ INLINE_MAX`, `unitsOf(T) = accUnits + (p − rolled) + 1 ≤ K_MAX`.
    ///      A rollover between prove and submit leaves `T` unchanged (D4 / D6, CTR-PQZ-0008).
    function _total(Op memory o, bytes calldata hint) internal view returns (bytes memory t) {
        Account storage a = $().acct[o.from][o.kv];
        uint64 r = a.rolled;
        uint64 p = o.p;
        if (p < a.floor || p > a.pendingCount) revert IPqzToken.PendingRange(p, a.floor, a.pendingCount);
        bool up = p >= r;
        uint256 n = up ? p - r : r - p;
        // Down (`p < rolled`) this is defence in depth: every rollover sets `floor ≥ rolled − INLINE_MAX`, so
        // `PendingRange` fires first for `rolled − p > INLINE_MAX` (PQZH op 7's 10 still applies here).
        if (n > (o.op == 7 && $().psid == PQZH_ID ? INLINE_MAX_PQZH : INLINE_MAX)) revert IPqzToken.InlineTooFar(n);
        t = _accOf(a, hint);
        _window(a, t, up ? r : p, n, up, false);
        PqzCt.addTrivial(t, o.shieldIn);
        PqzCt.reduce(t);
        uint256 units = uint256(a.accUnits) + 1;
        if (up) units += n;
        else if (units < n) revert IPqzToken.UnitsInvariant();
        else units -= n;
        if (units > K_MAX) revert IPqzToken.UnitsInvariant();
    }

    /// @dev `acc` (64-bit lanes; unreduced input to the sums): the materialised slots (or the hint, the packed stream,
    ///      when `keccak(hint) == accHash`) expanded, else the reference's `(u, v)`, else `Trivial(0)`.
    function _accOf(Account storage a, bytes calldata hint) internal view returns (bytes memory c) {
        if (a.flags & MAT != 0) {
            c = new bytes(PqzCt.CT);
            (uint256 ctp, uint256 nw) = (PqzCt.CTP, PqzCt.ACC_WORDS);
            uint256 d;
            assembly ("memory-safe") { d := add(c, 32) }
            if (hint.length == ctp && keccak256(hint) == a.accHash) {
                assembly ("memory-safe") { calldatacopy(d, hint.offset, ctp) }
            } else {
                uint256[PQZ_ACC_WORDS] storage w = a.accWords;
                assembly ("memory-safe") {
                    let b := w.slot
                    for { let i := 0 } lt(i, nw) { i := add(i, 1) } { mstore(add(d, shl(5, i)), not(sload(add(b, i)))) }
                }
            }
            PqzCt.expandAt(d, PqzCt.CT / 32);
            return c;
        }
        c = new bytes(PqzCt.CT);
        if (a.accBlob != address(0)) PqzCt.loadBlob(a.accBlob, a.accU, a.accV, c);
    }

    /// @dev `c ±= Σ pending[lo .. lo + n)` in order; with `aged`, entry `i` only at `block_i + ROLL_AGE` (D6). A
    ///      rollover (`aged`, always `up`) sums the packed groups unspread into two accumulators (`addBlobEO`) and spreads
    ///      once at the end (P46); a debit's window expands each entry on the fly (`addBlob`).
    function _window(Account storage a, bytes memory c, uint256 lo, uint256 n, bool up, bool aged) internal view {
        bytes memory x = new bytes(PqzCt.CT);
        bytes memory ea = aged ? new bytes(PqzCt.CT) : x;
        bytes memory eb = aged ? new bytes(PqzCt.CT) : x;
        for (uint256 k; k < n; ++k) {
            uint256 e = a.pending[uint64(lo + k)];
            (uint64 blk, bool skipped) = slotBlock(e);
            if (aged && blk + ROLL_AGE > block.number) revert IPqzToken.RollTooYoung(lo + k);
            if (skipped) continue; // CTR-PQZ-0041: a marked slot adds zero (it still counts one unit, by index)
            if (uint16(e >> 64) == 0) {
                if (up) PqzCt.addTrivial(c, uint64(e >> 96));
                else PqzCt.subTrivial(c, uint64(e >> 96));
            } else if (aged) {
                PqzCt.addBlobEO(ea, eb, x, address(uint160(e >> 96)), uint16(e >> 80), uint16(e >> 64));
            } else {
                PqzCt.addBlob(c, x, address(uint160(e >> 96)), uint16(e >> 80), uint16(e >> 64), !up);
            }
        }
        if (aged) PqzCt.combineEO(c, ea, eb);
    }

    /// @dev The authority (registry: the signing UA `from` itself over `authDigest`, purpose `zether-auth`; UA-6 U7), over
    ///      the statement and the proof's hash, then the proof. The hash comes first, for the authority signs it: `keccak256(proof)`,
    ///      hashed once, or on an `OFFCHAIN` token `offchainProofHash`, whose refusals of an empty proof (`PqzProofMissing`,
    ///      `PqzVerdictMismatch(4)`) so precede `AuthRejected` and the verdict's status. A starved registry
    ///      is `UAVerifyGas`, never `AuthRejected` (T-AUTH-4, as `UAStore.via`): its own
    ///      `UAVerifyGas`, or its frame out of gas (no revert data, at most the 1/64 kept here; review M5). The proof
    ///      (group 3f, spec §5.3): `PRECOMPILE` the precompile's verdict, `pqzVerdict` never read;
    ///      `OFFCHAIN` the verdict of the token's verifier over this statement and this proof (`requireVerdict`), the
    ///      precompile never called. The proof's hash goes into the debit's record on every token (CTR-PQZ-0083: calldata is no
    ///      state, and by the hash a proof from any other source is matched); `_record` writes the record's other words.
    function _check(
        Op memory o,
        bytes memory buf,
        bytes calldata proof,
        IUARegistry.UASig calldata authSig,
        IPqzToken.PqzSignedVerdict calldata pqzVerdict
    ) internal {
        bool offchain = $().pqzVerifyMode == OFFCHAIN;
        o.proofHash = offchain ? offchainProofHash(proof, pqzVerdict) : keccak256(proof);
        _auth(o, buf, authSig);
        if (offchain) {
            _offchain(o, buf, pqzVerdict);
        } else {
            uint256 len = o.stLen;
            assembly ("memory-safe") {
                calldatacopy(add(add(buf, 37), len), proof.offset, proof.length)
            }
            if (!verdict($().pqz, buf)) revert IPqzToken.ProofRejected();
        }
        $().debitRec[o.from][o.sendCounter].proofHash = o.proofHash;
    }

    /// @notice CTR-PQZ-0082: the proof's hash of an `OFFCHAIN` token's call. A carried proof is hashed, and `requireVerdict` compares
    ///         that hash with the verdict's; an empty one is `PqzProofMissing` on a `PROOF` token, and on a `HASH` token the hash
    ///         is the verdict's own (0: `PqzVerdictMismatch(4)`).
    function offchainProofHash(bytes calldata proof, IPqzToken.PqzSignedVerdict calldata pqzVerdict)
        internal
        view
        returns (bytes32 ph)
    {
        if (proof.length != 0) return keccak256(proof);
        if ($().pqzProofCarry != CARRY_HASH) revert IPqzToken.PqzProofMissing();
        ph = pqzVerdict.pqzVerdict.proofHash;
        if (ph == 0) revert IPqzToken.PqzVerdictMismatch(4);
    }

    function _auth(Op memory o, bytes memory buf, IUARegistry.UASig calldata authSig) internal view {
        requireHolder(o.registry, o.from, authDigest(buf, o.stLen, o.proofHash, o.named, o.domainSeparator), authSig);
    }

    /// @notice The holder's own signature over `d` (purpose `zether-auth`: `PqzAuth`, CTR-PQZ-0041's `PqzRollOver`): a refusal
    ///         `AuthRejected`, a starved check `UAVerifyGas`.
    function requireHolder(address registry, bytes32 ua, bytes32 d, IUARegistry.UASig calldata authSig) internal view {
        requireSigned(registry, ua, UAKinds.PURPOSE_ZETHER_AUTH, d, authSig);
    }

    /// @notice `requireHolder` under `purpose` (a taxed payment's `PqzTaxAuth` has its own, PTX-0032).
    function requireSigned(address registry, bytes32 ua, bytes32 purpose, bytes32 d, IUARegistry.UASig calldata authSig)
        internal
        view
    {
        uint256 g = gasleft();
        try IUARegistry(registry).requireAuthorized(ua, purpose, d, authSig) {}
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

    /// @dev The `OFFCHAIN` proof: the statement hashed in place (`buf + 37`, `stLen`: exactly the statement views' bytes),
    ///      `o.proofHash` the proof's (`offchainProofHash`).
    function _offchain(Op memory o, bytes memory buf, IPqzToken.PqzSignedVerdict calldata pqzVerdict) internal {
        uint256 len = o.stLen;
        bytes32 sh;
        assembly ("memory-safe") { sh := keccak256(add(buf, 37), len) }
        PqzPoolStmtLib.requireVerdict(sh, o.proofHash, pqzVerdict, $().psid, o.registry, o.domainSeparator);
    }

    // ------------------------------------------------------------------ the verifier (group 3f, spec §4, §5)

    /// @notice The `OFFCHAIN` acceptance of a proof (spec §5.3): `verdictStatus` 0, else its named refusal; `PqzVerified`. Its
    ///         code and `verdictStatus`'s are `PqzPoolStmtLib`'s, which every library of the token calls (one copy).
    ///         `psid` is the id field 2 must carry: op 1 its own (`s.psid`), a pool proof `poolPsid` (PQP-0061).
    function requireVerdict(
        bytes32 sh,
        bytes32 ph,
        IPqzToken.PqzSignedVerdict calldata v,
        bytes32 psid,
        address registry,
        bytes32 domainSeparator
    ) internal {
        uint256 r = verdictStatus(sh, ph, v, psid, registry, domainSeparator);
        if (r == 1) revert IPqzToken.PqzVerifierRevoked();
        if (r == 2) revert IPqzToken.PqzVerifierChanged();
        if (r == 3) revert IPqzToken.PqzVerdictRejected();
        if (r != 0) revert IPqzToken.PqzVerdictMismatch(uint8(r - 16));
        PqzStorage storage s = $();
        emit IPqzToken.PqzVerified(sh, ph, s.pqzVerifierUA, s.pqzVerifierEpoch);
    }

    /// @notice Spec §5.3 in order, against storage and what the token rebuilt (`sh` the statement's keccak, `ph` the
    ///         proof's): 0 accepted; 1 revoked (verifier 0); 2 the shape changed; 16 + the first mismatching `PqzVerdict`
    ///         field (`validUntil` below now); 3 the signature refused. A starved signature check reverts `UAVerifyGas`
    ///         (its own, or its frame out of gas: no data, at most the 1/64 kept here), never a refusal. Field 2 is compared
    ///         with `psid`, the caller's: op 1 passes the token's own id, the pool `poolPsid` (PQP-0061).
    function verdictStatus(
        bytes32 sh,
        bytes32 ph,
        IPqzToken.PqzSignedVerdict calldata sv,
        bytes32 psid,
        address registry,
        bytes32 domainSeparator
    ) internal view returns (uint256) {
        PqzStorage storage s = $();
        bytes32 v = s.pqzVerifierUA;
        if (v == 0) return 1;
        if (verifierShape(registry, v, false) != s.pqzVerifierShape) return 2;
        IPqzToken.PqzVerdict calldata pv = sv.pqzVerdict;
        if (pv.token != address(this)) return 16;
        if (pv.chainId != block.chainid) return 17;
        if (pv.proofSystemId != psid) return 18;
        if (pv.statementHash != sh) return 19;
        if (pv.proofHash != ph) return 20;
        if (pv.pqzVerifierEpoch != s.pqzVerifierEpoch) return 21;
        if (pv.validUntil < block.timestamp) return 22;
        bytes32 d = MessageHashUtils.toTypedDataHash(domainSeparator, keccak256(abi.encode(VERDICT_TYPEHASH, pv)));
        uint256 g = gasleft();
        try IUARegistry(registry).requireAuthorized(v, UAKinds.PURPOSE_PQZ_VERDICT, d, sv.sig) {}
        catch (bytes memory err) {
            if (
                (err.length == 4 && bytes4(err) == UAKinds.UAVerifyGas.selector)
                    || (err.length == 0 && gasleft() < g / 63)
            ) {
                revert UAKinds.UAVerifyGas();
            }
            return 3;
        }
        return 0;
    }

    /// @notice The verifier's shape (spec §4.1, C3): `keccak256` of a native id's code hash (no code: `keccak256("")`,
    ///         existing or not), a derived single key's kind, an `msig`'s structure with each slot's accepted flag and each
    ///         native member's code hash. `strict` (init, a proposal, a confirm) also refuses what spec §4.1 does not list:
    ///         an unregistered derived id `PqzVerifierUnregistered`, any other kind, a native id with code, an `msig`
    ///         member of another kind (a nested `msig` included) `PqzVerifierKind`. Every `OFFCHAIN` check recomputes it.
    function verifierShape(address registry, bytes32 v, bool strict) internal view returns (bytes32) {
        if (strict && v == 0) revert IPqzToken.PqzVerifierUnregistered(v); // the zero id is no UA (a transfer to 0 is no revocation)
        if (UAKinds.inNativeSpace(v)) return keccak256(abi.encode(UAKinds.EVM_EOA, _nativeCode(v, strict)));
        uint16 k = IUARegistry(registry).kindOf(v);
        if (strict && k == 0) revert IPqzToken.PqzVerifierUnregistered(v);
        if (k != UAKinds.MSIG) {
            if (strict && !_verifierKind(k)) revert IPqzToken.PqzVerifierKind(k);
            return keccak256(abi.encode(k));
        }
        IUARegistry.MsigStructure memory m = IUARegistry(registry).msigOf(v);
        uint256 signs = _signing(IUARegistry(registry), v);
        uint256 n = m.members.length;
        // abi.encode(k, threshold, n) ‖ n × abi.encode(kind, id, weight, code, accepted), in one buffer: linear in the slots
        bytes memory h = new bytes(96 + 160 * n);
        (uint256 p, uint256 t) = (0, m.threshold);
        assembly ("memory-safe") {
            p := add(h, 32)
            mstore(p, k)
            mstore(add(p, 32), t)
            mstore(add(p, 64), n)
            p := add(p, 96)
        }
        for (uint256 i; i < n; ++i) {
            IUARegistry.MsigMember memory x = m.members[i];
            bytes32 code;
            if (x.kind == UAKinds.EVM_EOA) code = _nativeCode(x.id, strict);
            else if (strict && !_verifierKind(x.kind)) revert IPqzToken.PqzVerifierKind(x.kind);
            assembly ("memory-safe") {
                mcopy(p, x, 96) // kind, id, weight: a word each, clean (decoded)
                mstore(add(p, 96), code)
                mstore(add(p, 128), and(shr(i, signs), 1))
                p := add(p, 160)
            }
        }
        return keccak256(h);
    }

    /// @dev The slots of the `msig` `v` that can sign, a bit each: `memberAccepted` of every slot in one read, its walk to the
    ///      holder paid once (`enabled` has no bit past the slots).
    function _signing(IUARegistry r, bytes32 v) private view returns (uint256) {
        (, uint256 enabled, uint256 accepted) = r.msigStateOf(v);
        return enabled & accepted;
    }

    /// @dev Spec §4.1's derived kinds, each verifiable without a SCaaS precompile (CTR-PQZ-0028's Change of 2026-12-16:
    ///      `fndsa512`, `slhdsa128s`, `mldsa87` on its cache only, `fndsa1024` added).
    function _verifierKind(uint16 k) private pure returns (bool) {
        return k == UAKinds.SECP256K1 || k == UAKinds.P256 || k == UAKinds.WEBAUTHN_P256 || k == UAKinds.MLDSA44
            || k == UAKinds.MLDSA65 || k == UAKinds.FNDSA512 || k == UAKinds.SLHDSA128S || k == UAKinds.MLDSA87
            || k == UAKinds.FNDSA1024;
    }

    /// @dev A native id's worst check, as a single verifier or an `msig` member (controller call T24c-1 (4)): 400,000, the
    ///      registry's worst native cap (`UAStore.SMART_KEY_1271_GAS`, its `_nativeCap` where a clone hash is set; no view
    ///      exposes it), erring toward refusal.
    uint256 internal constant NATIVE_VERIFY_GAS = 400_000;
    /// @dev The registry's `msig` bound terms (`UARegistryRegLib.MSIG_MEMBER_GAS`, `MSIG_ACCEPTED_GAS`).
    uint256 internal constant MSIG_MEMBER_GAS = 45_000;
    uint256 internal constant MSIG_ACCEPTED_GAS = 3_500;
    /// @dev What the token reads per slot of an `msig` verifier at every verdict (`verifierShape`: every slot, enabled or not),
    ///      beside `REST`: a native member's cold code hash and the structure's copies through the registry and the token, at
    ///      most 5,601 a slot measured (256 slots, the record held by a predecessor; `PqzPoolRest.t.sol`
    ///      `test_offchainRest_msigSlots_*`, 16, 128 and 256 slots at generations 1 and 2), rounded up.
    uint256 internal constant MSIG_SLOT_GAS = 6_000;
    /// @dev Line 1's gas a byte of `A` beside its calldata's 16 (R2-1, controller 2026-12-19): the verdict's signature object
    ///      copied through the token, the clone and the registry, one member's frame included; at most 4.58 a byte measured
    ///      (16 `fndsa512` members; step A, the verifier kinds' signature sizes alone and as 16 members up to line 2's largest
    ///      `A`; `PqzPoolRest.t.sol` `test_offchainRest_sigBytes`), rounded up.
    uint256 internal constant SIG_EXEC_GAS = 5;
    /// @dev The registry's terms of a record another generation holds (`UARegistryRegLib.LINE_HOP_GAS`, `VO_READ_GAS`).
    uint256 internal constant LINE_HOP_GAS = 13_100;
    uint256 internal constant VO_READ_GAS = 60_000;

    /// @notice `verifierShape` strict (init, a proposal, a confirm) and the verifier's gas bound (CTR-PQZ-0028's Change of
    ///         2026-12-16 (2), controller call T24c-2): `W + ⌊W / 63⌋ + 5,000 + REST + (16 + SIG_EXEC_GAS) · A ≤ cap` (the
    ///         standard path, the verifier's execution on it; `SIG_EXEC_GAS` the signature's copies, R2-1) and `REST_FLOOR + 64 · A ≤ cap` (the EIP-7976 floor path), else `PqzVerifierGas`:
    ///         together `15,000 + max(standard, floor) ≤ cap`, the 15,000 intrinsic inside each figure once; `cap` the
    ///         registry's `txGasCap()`, `REST` / `REST_FLOOR` the set's `PQZ_VERIFIER_REST_GAS` / `PQZ_VERIFIER_REST_FLOOR_GAS`,
    ///         `W` and `A` by `_verifierWorst`. The kind and registration refusals come first (`verifierShape`).
    function verifierStrict(address registry, bytes32 v) internal view returns (bytes32 shape) {
        shape = verifierShape(registry, v, true);
        (uint256 w, uint256 a) = _verifierWorst(
            IUARegistry(registry), v, UAKinds.inNativeSpace(v) ? UAKinds.EVM_EOA : IUARegistry(registry).kindOf(v)
        );
        uint256 cap = IUARegistry(registry).txGasCap();
        if (
            w + w / 63 + SigCheck.GAS_MARGIN + PqzSet.PQZ_VERIFIER_REST_GAS + (16 + SIG_EXEC_GAS) * a > cap
                || PqzSet.PQZ_VERIFIER_REST_FLOOR_GAS + 64 * a > cap
        ) {
            revert IPqzToken.PqzVerifierGas();
        }
    }

    /// @dev The verdict check's worst gas `W` and its signature's calldata `A` (CTR-UA-0016's count): a native id
    ///      `NATIVE_VERIFY_GAS`; a derived key its kind's `verifyCap`; a record another generation of the line holds
    ///      (`holderOf`) the holder's own worst, one hand-off and the walk, and first this generation's cap and reads when it
    ///      carries the kind verify-only, as the registry's own bound counts them (`UARegistryRegLib._slotCap`; `kindOf`
    ///      answers for the whole line, `verifyCap` for this generation only); an `msig` the dearest minimal authorizing set of the
    ///      slots that can sign (`_signing`), as the registry's own bound counts it (ruling R2): `c` the count of the
    ///      lightest weights reaching the threshold (all when they cannot), the `c` largest caps + `c` × 45,000 + 3,500 +
    ///      the hold for the largest cap above 400,000, and the `c` largest slot sizes; plus `MSIG_SLOT_GAS` for every slot,
    ///      signing or not: the shape read of each verdict, which the registry's bound does not know.
    function _verifierWorst(IUARegistry r, bytes32 v, uint16 k) private view returns (uint256 w, uint256 a) {
        if (UAKinds.isNative(k)) return (NATIVE_VERIFY_GAS, _sigSize(k));
        (address h,,) = r.holderOf(v);
        if (h != address(0) && h != address(r)) {
            (w, a) = _verifierWorst(IUARegistry(h), v, k);
            w += w / 63 + SigCheck.GAS_MARGIN + (r.generation() - IUARegistry(h).generation()) * LINE_HOP_GAS;
            uint256 own = k == UAKinds.MSIG ? 0 : r.verifyCap(k); // an `msig` is forwarded whole to its holder (R6)
            if (own != 0) w += own + VO_READ_GAS;
            return (w, a);
        }
        if (k != UAKinds.MSIG) return (r.verifyCap(k), _sigSize(k));
        IUARegistry.MsigStructure memory m = r.msigOf(v);
        uint256 n = m.members.length;
        uint256[] memory caps = new uint256[](n);
        uint256[] memory sizes = new uint256[](n);
        uint256[] memory weights = new uint256[](n);
        uint256 signs = _signing(r, v);
        uint256 j;
        for (uint256 i; i < n; ++i) {
            if (signs >> i & 1 == 0) continue;
            (caps[j], sizes[j]) = _verifierWorst(r, m.members[i].id, m.members[i].kind);
            weights[j++] = m.members[i].weight;
        }
        assembly ("memory-safe") {
            mstore(caps, j)
            mstore(sizes, j)
            mstore(weights, j)
        }
        _sort(caps);
        _sort(sizes);
        _sort(weights);
        uint256 c;
        for (uint256 acc; acc < m.threshold && c < j; ++c) {
            acc += weights[c];
        }
        w = c * MSIG_MEMBER_GAS + MSIG_ACCEPTED_GAS + n * MSIG_SLOT_GAS;
        for (uint256 i; i < c; ++i) {
            (w, a) = (w + caps[j - 1 - i], a + sizes[j - 1 - i]);
        }
        if (j != 0 && caps[j - 1] > NATIVE_VERIFY_GAS) w += (caps[j - 1] - NATIVE_VERIFY_GAS) / 63;
    }

    /// @dev A signature's calldata as CTR-UA-0016 counts it: 192 + the kind's largest signature in words (the registry's
    ///      `_sigBytes`; 1,024 for a classical kind and a native id).
    function _sigSize(uint16 k) internal pure returns (uint256) {
        uint256 b = 1_024;
        if (k == UAKinds.MLDSA44) b = 2_420;
        else if (k == UAKinds.MLDSA65) b = 3_309;
        else if (k == UAKinds.FNDSA512) b = 666;
        else if (k == UAKinds.SLHDSA128S) b = 7_856;
        else if (k == UAKinds.MLDSA87) b = 4_627;
        else if (k == UAKinds.FNDSA1024) b = 1_280;
        return 192 + (b + 31) / 32 * 32;
    }

    /// @dev Insertion sort, ascending (a verifier `msig`'s few slots).
    function _sort(uint256[] memory x) private pure {
        for (uint256 i = 1; i < x.length; ++i) {
            for (uint256 j = i; j > 0 && x[j - 1] > x[j]; --j) {
                (x[j - 1], x[j]) = (x[j], x[j - 1]);
            }
        }
    }

    /// @dev A native id's code hash, `keccak256("")` for an account without code; `strict`: real code (not the EIP-7702
    ///      designator) is refused `PqzVerifierKind(EVM_CONTRACT)` (the registry would take ERC-1271 for it).
    function _nativeCode(bytes32 id, bool strict) private view returns (bytes32 h) {
        address a = address(uint160(uint256(id)));
        if (strict && SigCheck.isContract(a)) revert IPqzToken.PqzVerifierKind(UAKinds.EVM_CONTRACT);
        h = a.codehash;
        if (h == 0) h = keccak256("");
    }

    /// @notice The EIP-712 digest of `PqzAuth` (TS-D19) of the statement in `buf`: `hashStruct` is the typehash, the op byte
    ///         and the 640 header bytes as they stand, then `bodyHash = keccak256(statement[640:])` in place (no copy), then
    ///         `proofHash = ph`, the calldata proof's keccak256, then the auditor's three `words` (ABS-0010).
    function authDigest(bytes memory buf, uint256 stLen, bytes32 ph, bytes32[3] memory words, bytes32 domainSeparator)
        internal
        pure
        returns (bytes32)
    {
        bytes32 th = AUTH_TYPEHASH;
        bytes32 h;
        assembly ("memory-safe") {
            let p := mload(0x40)
            mstore(p, th)
            mstore(add(p, 32), shr(248, mload(add(buf, 32))))
            mcopy(add(p, 64), add(buf, 37), 640)
            mstore(add(p, 704), keccak256(add(buf, 677), sub(stLen, 640)))
            mstore(add(p, 736), ph)
            mcopy(add(p, 768), words, 96)
            h := keccak256(p, 864)
        }
        return MessageHashUtils.toTypedDataHash(domainSeparator, h);
    }

    /// @dev Plan 5h D4: `acc` = the fresh reference `(blob, uOff, vOff)`, `accUnits = 1`, `rolled = floor = cleared = p`
    ///      (a debit with `p < rolled` un-rolls `[p, rolled)`: pending again, rolled again later); no slot is deleted
    ///      (group 3h PP-1); the debit record and `lastDebit` (PP-2, `_record`); `totalShielded += shieldIn − fee −
    ///      amount` (D19: the token moves the same public units into and out of `SHIELD_POOL`; checked, so a fee or burn
    ///      above it reverts). SAU-0078: `_offsets`, as `_credit`.
    function _debit(Op memory o, address ptr, uint256 uOff, uint256 vOff) internal {
        _offsets(uOff, vOff);
        PqzStorage storage s = $();
        Account storage a = s.acct[o.from][o.kv];
        uint64 p = o.p;
        _record(s, a, o);
        (a.accBlob, a.accU, a.accV, a.accUnits, a.flags) = (ptr, uint16(uOff), uint16(vOff), 1, a.flags & ~MAT);
        (a.rolled, a.floor, a.cleared) = (p, p, p);
        s.totalShielded = s.totalShielded + o.shieldIn - o.fee - o.amount;
        emit IPqzToken.Debited(o.from, o.kv, p, p, ptr);
    }

    /// @dev PP-2: `debitRec[from][k]` (`k` the counter before the increment) and `lastDebit = k + 1`, before `accBlob`
    ///      is overwritten: `prevBlob` the account's blob of its previous debit (a rollover never changes it; 0 for the
    ///      first), `Δp = p − p_prev` (`p_prev` from the previous record, 0 for the first; within `PqzSet.DELTA_P_MAX` by
    ///      the units rule), `prevCounter = lastDebit − 1`; `w1` per R1; `proofStore` the setting in force at this debit (T60).
    function _record(PqzStorage storage s, Account storage a, Op memory o) internal {
        uint64 k = o.sendCounter;
        uint64 last = a.lastDebit;
        mapping(uint64 => DebitRecord) storage rec = s.debitRec[o.from];
        uint64 pPrev = last == 0 ? 0 : uint64(rec[last - 1].w0 >> 32);
        uint64 prev = last == 0 ? 0 : last - 1;
        bool wide = o.shieldIn != 0 || o.kv != 0 || (last != 0 && prev + 1 != k);
        rec[k].w0 = uint256(uint160(a.accBlob)) << 96 | uint256(o.p) << 32 | uint256(uint16(o.p - pPrev)) << 16
            | uint256(s.proofStore) << 8 | (wide ? RECORD | WIDE : RECORD);
        if (wide) rec[k].w1 = o.shieldIn << 192 | uint256(o.kv) << 128 | uint256(prev) << 64;
        a.lastDebit = k + 1;
    }

    /// @dev Group 3h (spec §4.2, PP-4, C7): under `LOG`, after the debit settled (its proof checked in either verify mode), the
    ///      event `PqzDebitProof(blob, from, sendCounter, header, proof)`: `header` the verified statement's first 640 bytes,
    ///      copied from the buffer the proof was checked over, `proof` the calldata proof; under `NONE` nothing. Every debit
    ///      form and both proof systems; `blob` the debit's op blob (`Debited`'s, the account's `accBlob` now).
    function _logProof(Op memory o, bytes memory buf, bytes calldata proof) internal {
        _logHeader(o, buf, proof, HEADER);
    }

    /// @dev `_logProof` with the statement's first `len` bytes (a taxed payment's 1,024: the header and the rule block, PTX-0034).
    function _logHeader(Op memory o, bytes memory buf, bytes calldata proof, uint256 len) internal {
        PqzStorage storage s = $();
        if (s.proofStore != LOG) return;
        bytes memory h = new bytes(len);
        assembly ("memory-safe") { mcopy(add(h, 32), add(buf, 37), len) }
        emit IPqzToken.PqzDebitProof(s.acct[o.from][o.kv].accBlob, o.from, o.sendCounter, h, proof);
    }

    /// @dev `sendCounter[from]++` (one per UA, every version: J2); the debit's `entryRef` (counter before the increment).
    function _sent(Op memory o) internal returns (bytes32) {
        $().sendCounter[o.from] = o.sendCounter + 1;
        return entryRefOf(o.chainUid, o.from, o.sendCounter);
    }

    /// @notice `entryRef` (§7.4, §8.1).
    function entryRefOf(bytes32 chainUid, bytes32 from, uint64 counter) internal view returns (bytes32) {
        return keccak256(abi.encode(TAG_ENTRY, block.chainid, chainUid, address(this), from, uint256(counter)));
    }

    /// @dev The key of a holder that gets a pending entry (shield, op 1 and op 7 legs): `_keyPtr`, and on a PQZH value
    ///      token a single-key `mldsa44` / `mldsa65` / `fndsa512` / `mldsa87` / `fndsa1024` UA only (owner 2026-10-27, C0-2: the calldata of a
    ///      debit by any other holder, an `msig` quorum, may not fit one transaction). The fee beneficiary is exempt (a
    ///      public credit).
    function _creditKey(address registry, bytes32 ua) internal view returns (address ptr, uint64 v) {
        bool proven;
        (v, ptr, proven) = _keyOf(registry, ua); // KV-7: the key and its version, one read
        if (!_usable(proven, ptr)) revert IPqzToken.AccountNotRegistered(ua);
        if ($().psid == PqzSet.PQZH_ID) {
            uint16 k = IUARegistry(registry).kindOf(ua);
            if (
                k != UAKinds.MLDSA44 && k != UAKinds.MLDSA65 && k != UAKinds.FNDSA512 && k != UAKinds.MLDSA87
                    && k != UAKinds.FNDSA1024
            ) {
                revert IPqzToken.PqzhHolderKind(ua, k);
            }
        }
    }

    /// @dev The current PQZ key pointer of a holder (`AccountNotRegistered` otherwise, for a key not proven on this chain
    ///      (UA8-D9: `recordOf` lists unproven keys too), or for a key of another length).
    function _keyPtr(address registry, bytes32 ua) internal view returns (address ptr) {
        (ptr,) = _keyPtrV(registry, ua);
    }

    /// @dev `_keyPtr` with the key's version, read in the same call (group 3h R2: the auditor's in the blob tail).
    function _keyPtrV(address registry, bytes32 ua) internal view returns (address ptr, uint64 v) {
        bool proven;
        (v, ptr, proven) = _keyOf(registry, ua);
        if (!_usable(proven, ptr)) revert IPqzToken.AccountNotRegistered(ua);
    }

    /// @dev Version `v`'s key pointer under the same check (KV-10: rollover and prepare of any version that passed it).
    function _keyAt(address registry, bytes32 ua, uint64 v) internal view returns (address ptr) {
        bool proven;
        (ptr, proven) = _keyAtOf(registry, ua, v);
        if (!_usable(proven, ptr)) revert IPqzToken.AccountNotRegistered(ua);
    }

    /// @dev CTR-PQZ-0037 / CTR-UA-0043: every current PQZ key read of the token, by its class: `PRECOMPILE` the registry key
    ///      (`pqzKeyOf`), `OFFCHAIN` the scoped record (`pqzScopedKeyOf`) of scope 0 (`offchain-shared`) or the token
    ///      (`offchain-token`). No site reads the registry views directly; an `OFFCHAIN` token never reads the registry key.
    function _keyOf(address registry, bytes32 ua) internal view returns (uint64 v, address ptr, bool proven) {
        PqzStorage storage s = $();
        if (s.pqzVerifyMode == OFFCHAIN) {
            (v, ptr,, proven) = IUARegistry(registry).pqzScopedKeyOf(ua, s.pqzOwnKey ? address(this) : address(0));
        } else {
            (v, ptr,, proven) = IUARegistry(registry).pqzKeyOf(ua);
        }
    }

    /// @dev `_keyOf`'s stored version `v` (`pqzKeyAt` / `pqzScopedKeyAt`), every historical read.
    function _keyAtOf(address registry, bytes32 ua, uint64 v) internal view returns (address ptr, bool proven) {
        PqzStorage storage s = $();
        if (s.pqzVerifyMode == OFFCHAIN) {
            (ptr,, proven) = IUARegistry(registry).pqzScopedKeyAt(ua, s.pqzOwnKey ? address(this) : address(0), v);
        } else {
            (ptr,, proven) = IUARegistry(registry).pqzKeyAt(ua, v);
        }
    }

    /// @dev The mode's key check (KV-12, spec §6 AV-6): `PRECOMPILE` a key proven on this chain, `OFFCHAIN` any stored key
    ///      (its verifier checks `R_REG`, the stored proof bytes and single ownership off chain); both the set's exact
    ///      length (`PqzCt.PK + 1` bytes of code). A proven key never reads the mode (slot 0, warm on every debit anyway).
    function _usable(bool proven, address ptr) internal view returns (bool) {
        return (proven || $().pqzVerifyMode == OFFCHAIN) && ptr.code.length == PqzCt.PK + 1;
    }

    // ------------------------------------------------------------------ the buffer `u8(op) ‖ be32(len) ‖ stmt ‖ proof`

    function _buffer(uint8 op, uint256 stLen, uint256 proofLen) internal pure returns (bytes memory buf) {
        buf = new bytes(5 + stLen + proofLen);
        assembly ("memory-safe") { mstore(add(buf, 32), or(shl(248, op), shl(216, stLen))) }
    }

    /// @dev The 20 header words (§7.7) at statement offset 0.
    function _header(bytes memory buf, Op memory o, Env memory e) internal view {
        _mem(
            buf,
            0,
            abi.encode(
                o.opTag, $().psid, block.chainid, address(this), e.registry, o.from, o.to, o.ben, o.fee, o.amount
            )
        );
        _mem(
            buf,
            320,
            abi.encode(
                o.recipient,
                uint256(o.sendCounter),
                uint256(o.p),
                o.validUntil,
                o.auditorOn,
                o.shieldIn,
                e.chainUid,
                e.binding,
                uint256(uint128(o.salt)),
                o.memoHash
            )
        );
    }

    /// @dev Every coefficient of a ciphertext part `< q`.
    function _canon(bytes calldata x) internal pure {
        if (!PqzCt.isCanonical(x)) revert IPqzToken.NonCanonical();
    }

    /// @dev Statement offset `off` (the buffer's 5-byte prefix skipped).
    function _mem(bytes memory buf, uint256 off, bytes memory x) internal pure {
        assembly ("memory-safe") { mcopy(add(add(buf, 37), off), add(x, 32), mload(x)) }
    }

    function _cd(bytes memory buf, uint256 off, bytes calldata x) internal pure {
        assembly ("memory-safe") { calldatacopy(add(add(buf, 37), off), x.offset, x.length) }
    }

    function _key(bytes memory buf, uint256 off, address ptr) internal view {
        uint256 pk = PqzCt.PK;
        assembly ("memory-safe") { extcodecopy(ptr, add(add(buf, 37), off), 1, pk) }
    }
}
