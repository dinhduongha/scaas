// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {MessageHashUtils} from "@openzeppelin/contracts/utils/cryptography/MessageHashUtils.sol";
import {HashToCurve} from "../../common/HashToCurve.sol";
import {SSTORE2} from "../../common/SSTORE2.sol";
import {ChainEnvCode} from "../../factory/ChainEnvCode.sol";
import {IFactoryToken, ENV_ZETHER_POOL, pqzPoolFirstSet, zetherPoolFirstSet} from "../../factory/IFactoryToken.sol";
import {IOpenFactory} from "../../factory/IOpenFactory.sol";
import {IAdmin} from "../../governance/IAdmin.sol";
import {IRegulatedToken} from "../../regulated/IRegulatedToken.sol";
import {TokenStore} from "../../metatx/TokenStore.sol";
import {IUARegistry} from "../../ua/IUARegistry.sol";
import {IZetherToken} from "../IZetherToken.sol";
import {ZetherLib} from "../ZetherLib.sol";
import {ZetherTranscript} from "../ZetherTranscript.sol";
import {ZetherTypes} from "../ZetherTypes.sol";
import {IZetherPool} from "./IZetherPool.sol";
import {IZetherPoolVerifier} from "./IZetherPoolVerifier.sol";
import {PoseidonBls} from "./PoseidonBls.sol";
import {ZetherPoolStore} from "./ZetherPoolStore.sol";
import {ZetherPoolTypes} from "./ZetherPoolTypes.sol";

/// @title The Zether pool's body (anonymity contract spec §4, §5). So far: the note tree and the association tree
///        (ZAP-0007, ZAP-0012, ZAP-0025's rewrite rule; one `PoseidonBls` call per tree update) and the derivations (ZAP-0005,
///        ZAP-0006, ZAP-0024), the key check (ZAP-0009), the Σ links and opening PoKs (ZAP-0039, ZAP-0040, ZAP-0065, ZAP-0067, ZAP-0070),
///        internal; the creation checks and the resolution (ZAP-0001, ZAP-0002, ZAP-0003), `init`, public (linked, reached by
///        `ZetherLib.init` under the token's DELEGATECALL). UNAUDITED.
library ZetherPoolLib {
    uint256 internal constant DEPTH = 32;
    uint256 internal constant WINDOW = 30; // the last roots kept per tree (ZAP-0007, ZAP-0012)
    uint256 private constant R = ZetherPoolTypes.R;

    /// The chain words every Σ and PoK transcript absorbs first (ZAP-0070): `chainUid`, `chainid`, the token.
    struct Dom {
        bytes32 chainUid;
        uint256 chainId;
        address token;
    }

    /// A commitment's bases from its key (ZAP-0009's preimage): `B_1` of its row, the shared `B_2`, `B_3`.
    struct Bases {
        IZetherToken.G1 b1;
        IZetherToken.G1 b2;
        IZetherToken.G1 b3;
    }

    /// The deposit's points and words the Σ link binds (ZAP-0039), all the entry's.
    struct DepositLinkStmt {
        IZetherToken.G1 hPool;
        IZetherToken.G1 cOut;
        IZetherToken.G1 dOut;
        bytes32 leaf;
        bytes32 label;
        bytes32 depositor;
        bytes32 entryRef;
    }

    /// §5: the token's SaltedEIP712 domain separator and its own `chainUid`, the word every signed struct carries
    /// (filled by the token, never taken from an argument).
    struct Typed {
        bytes32 separator;
        bytes32 chainUid;
    }

    /// The hidden withdraw's recipient key and UA, the auditor key and its epoch (ZAP-0065).
    struct CreditLinkStmt {
        IZetherToken.G1 yRcpt;
        bytes32 recipient;
        IZetherToken.G1 yA;
        uint64 keyEpoch;
    }

    uint8 internal constant MODE_CUSTOM = 1; // ZAP-0001: 0 DEFAULT, 1 CUSTOM, 2 OFF
    uint8 internal constant MODE_OFF = 2;
    uint8 internal constant CHAIN_DERIVED = 1; // ZAP-0044: 0 ALL, 1 CHAIN_DERIVED, 2 NAMED_ASP
    uint8 internal constant NAMED_ASP = 2;
    uint8 internal constant RAGEQUIT_CREATOR = 1; // ZAP-0055: 0 LINEAGE, 1 CREATOR
    uint256 internal constant MAX_DENOMINATIONS = 8; // ZAP-0002
    // ZAP-0055: a populated delivery's scheme and lengths
    uint8 internal constant KEM_SCHEME_MLKEM = 1;
    uint256 internal constant KEM_CT_LEN = 1600;
    uint256 internal constant SEALED_NOTE_LEN = 93;
    uint256 internal constant CREATOR_MEMO_LEN = 49;
    uint256 internal constant MAX_PAGE = 100; // ZAP-0066, `OpenFactory.MAX_PAGE`

    /// §5, ZAP-0085: the typed structs' typehashes, each its type string with the referenced types sorted by name. The
    /// statement structs give `ctx`; the signed ones nest their statement and add the proofs' and Σ links' hashes.
    bytes32 internal constant TH_DEPOSIT_HIDDEN_STATEMENT = keccak256(
        "ZetherPoolDepositHiddenStatement(bytes32 chainUid,bytes32 depositor,ZetherMulti transfer,bytes32 leaf,bytes32 label,bytes32 deliveryHash,uint64 validUntilBlock)"
        "G1(bytes32 x0,bytes32 x1,bytes32 y0,bytes32 y1)ZetherLeg(G1 yTo,G1 cOut,G1 cAud,G1 dAud)"
        "ZetherMulti(uint64 accSeq,uint64 sendCounter,uint256 validUntilBlock,bytes16 salt,bytes32 beneficiaryUA,uint256 decoyFee,G1 yFrom,G1 dOut,G1 cDeb,ZetherLeg[] legs,bytes sealedMemo)"
    );
    bytes32 internal constant TH_DEPOSIT_HIDDEN = keccak256(
        "ZetherPoolDepositHidden(ZetherPoolDepositHiddenStatement statement,bytes32 transferProofHash,bytes32 sigmaHash,bytes32 depositProofHash)"
        "G1(bytes32 x0,bytes32 x1,bytes32 y0,bytes32 y1)ZetherLeg(G1 yTo,G1 cOut,G1 cAud,G1 dAud)"
        "ZetherMulti(uint64 accSeq,uint64 sendCounter,uint256 validUntilBlock,bytes16 salt,bytes32 beneficiaryUA,uint256 decoyFee,G1 yFrom,G1 dOut,G1 cDeb,ZetherLeg[] legs,bytes sealedMemo)"
        "ZetherPoolDepositHiddenStatement(bytes32 chainUid,bytes32 depositor,ZetherMulti transfer,bytes32 leaf,bytes32 label,bytes32 deliveryHash,uint64 validUntilBlock)"
    );
    bytes32 internal constant TH_DEPOSIT_PUBLIC = keccak256(
        "ZetherPoolDepositPublic(bytes32 chainUid,bytes32 depositor,uint64 denomination,bytes32 rightPair,bytes16 salt,uint64 nonce,bytes32 deliveryHash,uint64 validUntilBlock)"
    );
    bytes32 internal constant TH_WITHDRAW = keccak256(
        "ZetherPoolWithdraw(bytes32 chainUid,bytes32 root,bytes32 aspRoot,bytes32 nullifier,bytes32 changeLeaf,uint8 leg,bytes32 recipient,uint64 amount,bytes32 relayer,uint64 fee,uint64 validUntilBlock)"
    );
    bytes32 internal constant TH_WITHDRAW_CTX = keccak256(
        "ZetherPoolWithdrawCtx(ZetherPoolWithdraw w,bytes32 deliveryHash,bytes32 auditorLinkHash)"
        "ZetherPoolWithdraw(bytes32 chainUid,bytes32 root,bytes32 aspRoot,bytes32 nullifier,bytes32 changeLeaf,uint8 leg,bytes32 recipient,uint64 amount,bytes32 relayer,uint64 fee,uint64 validUntilBlock)"
    );
    bytes32 internal constant TH_WITHDRAW_HIDDEN = keccak256(
        "ZetherPoolWithdrawHidden(bytes32 chainUid,bytes32 root,bytes32 aspRoot,bytes32 nullifier,bytes32 changeLeaf,bytes32 recipient,bytes32 wMemo,bytes32 relayer,uint64 fee,uint64 validUntilBlock)"
    );
    bytes32 internal constant TH_WITHDRAW_HIDDEN_CTX = keccak256(
        "ZetherPoolWithdrawHiddenCtx(ZetherPoolWithdrawHidden w,bytes32 creditHash,bytes32 deliveryHash,bytes32 auditorLinkHash)"
        "ZetherPoolWithdrawHidden(bytes32 chainUid,bytes32 root,bytes32 aspRoot,bytes32 nullifier,bytes32 changeLeaf,bytes32 recipient,bytes32 wMemo,bytes32 relayer,uint64 fee,uint64 validUntilBlock)"
    );
    bytes32 internal constant TH_RAGEQUIT_STATEMENT = keccak256(
        "ZetherPoolRagequitStatement(bytes32 chainUid,bytes32 label,uint32 leafIndex,uint64 amount,bytes32 nullifier,uint64 validUntilBlock)"
    );
    bytes32 internal constant TH_RAGEQUIT = keccak256(
        "ZetherPoolRagequit(ZetherPoolRagequitStatement statement,bytes32 proofHash)"
        "ZetherPoolRagequitStatement(bytes32 chainUid,bytes32 label,uint32 leafIndex,uint64 amount,bytes32 nullifier,uint64 validUntilBlock)"
    );
    bytes32 internal constant TH_ASP_ROOT =
        keccak256("ZetherPoolAspRoot(bytes32 chainUid,bytes32 root,uint64 seq,uint64 validUntilBlock)");

    /// ZAP-0001, ZAP-0002, ZAP-0003: the pool field of `c` checked, resolved once and stored; `kind` the token's. The other design's
    /// field must be empty (`ConfigFieldForOtherKind(4)`), `mode > 2` is `PoolConfigInvalid(1)`. `OFF`, and `DEFAULT` with
    /// every other field zero (else `PoolConfigInvalid` at the first set one), off unless `DEFAULT` on an eligible token:
    /// kind 2 or 3, the env's pool verifier set (`deps[ENV_ZETHER_POOL]`) published and its probe true here. `CUSTOM`
    /// needs the set (`ConfigFieldForOtherKind(4)` without it), passes the field checks in ZAP-0002's order, then
    /// `DepositProofSystemNotBuilt` for LegoGroth16 (this code builds no circuit 19), then the probe
    /// (`VerifierUnsupportedOnThisChain` on false). A pool that is on has its key digests checked (`PoolKeyDigest`,
    /// `DEFAULT` too), its sink key, pool constant and empty roots fixed.
    function init(IFactoryToken.ConfidentialConfig memory c, uint8 kind) public {
        IFactoryToken.ZetherPoolConfig memory z = c.zetherPool;
        if (c.pqzPool.mode != 0 || pqzPoolFirstSet(c.pqzPool) != 0) revert IFactoryToken.ConfigFieldForOtherKind(4);
        if (z.mode > MODE_OFF) revert IFactoryToken.PoolConfigInvalid(1);
        IZetherPoolVerifier set = IZetherPoolVerifier(ChainEnvCode.dep(ENV_ZETHER_POOL));
        if (z.mode != MODE_CUSTOM) {
            uint8 f = zetherPoolFirstSet(z);
            if (f != 0) revert IFactoryToken.PoolConfigInvalid(f);
            bool plain = kind == TokenStore.KIND_NORMAL_ZETHER || kind == TokenStore.KIND_WRAPPED_ZETHER;
            if (z.mode == MODE_OFF || !plain || address(set) == address(0) || !_supported(set)) return;
        } else {
            if (address(set) == address(0)) revert IFactoryToken.ConfigFieldForOtherKind(4);
            _checkCustom(z, kind, c.maxShielded, c.auditorMode);
            if (z.depositProofSystem == 1) revert IZetherPool.DepositProofSystemNotBuilt();
            if (!_supported(set)) revert IZetherToken.VerifierUnsupportedOnThisChain(address(set), "");
        }
        ZetherPoolStore.Layout storage l = ZetherPoolStore.$();
        l.poolOn = true;
        l.ragequitMode = z.ragequitMode;
        l.auditorLink = z.auditorLink;
        l.associationMode = z.associationMode;
        l.depositProofSystem = z.depositProofSystem;
        l.aspUA = z.aspUA;
        l.denominations = z.denominations;
        _checkKeys(set, [_withdrawId(false), _withdrawId(true), _ragequitId(), _depositId()]);
        bytes32 uid = ChainEnvCode.chainUid();
        (l.poolId, l.sinkKey) = (_poolId(uid, address(this)), _sinkKey(uid, address(this)));
        _initTrees(z.associationMode == CHAIN_DERIVED);
    }

    // ------------------------------------------------------------------ views (ZAP-0066), read by module O

    /// ZAP-0001: the resolved state, fixed at `init`; false on a token without a pool.
    function poolOn() public view returns (bool) {
        return ZetherPoolStore.$().poolOn;
    }

    /// The resolved configuration: the stored fields; `mode` 2 `OFF` (every field zero) when the pool is off, else 1
    /// `CUSTOM` when a field is set and 0 `DEFAULT` when none is (an all-zero `CUSTOM` is the same pool as `DEFAULT`).
    function poolConfig() public view returns (IFactoryToken.ZetherPoolConfig memory c) {
        ZetherPoolStore.Layout storage l = ZetherPoolStore.$();
        if (!l.poolOn) {
            c.mode = MODE_OFF;
            return c;
        }
        c.denominations = l.denominations;
        c.ragequitMode = l.ragequitMode;
        c.auditorLink = l.auditorLink;
        c.associationMode = l.associationMode;
        c.aspUA = l.aspUA;
        c.depositProofSystem = l.depositProofSystem;
        if (zetherPoolFirstSet(c) != 0) c.mode = MODE_CUSTOM;
    }

    /// ZAP-0005: `H_pool`, `O` (all zero) when the pool is off.
    function poolSink() public view returns (IZetherToken.G1 memory p) {
        bytes memory k = ZetherPoolStore.$().sinkKey;
        if (k.length == 128) p = abi.decode(k, (IZetherToken.G1));
    }

    /// ZAP-0006: the pool constant, 0 when the pool is off.
    function poolId() public view returns (uint256) {
        return ZetherPoolStore.$().poolId;
    }

    /// ZAP-0011: the delivery records `from` .. `from + n` with their leaves, each decoded from its SSTORE2 data
    /// (`kemScheme ‖ kemCt ‖ sealedNote ‖ creatorMemo`, the memo the rest); a page past the end is short or empty.
    function poolDeliveries(uint32 from, uint32 n)
        public
        view
        returns (ZetherPoolTypes.ZetherPoolDeliveryRecord[] memory r)
    {
        if (n > MAX_PAGE) revert IOpenFactory.PageTooLarge(n);
        ZetherPoolStore.Layout storage l = ZetherPoolStore.$();
        uint256 count = l.deliveryCount;
        uint256 m = from >= count ? 0 : count - from < n ? count - from : n;
        r = new ZetherPoolTypes.ZetherPoolDeliveryRecord[](m);
        for (uint256 i; i < m; ++i) {
            ZetherPoolStore.Delivery storage s = l.deliveries[from + i];
            r[i].leafIndex = s.leafIndex;
            uint256 len = s.pointer.code.length - 1;
            ZetherPoolTypes.ZetherPoolDelivery memory d = r[i].delivery;
            d.kemScheme = uint8(SSTORE2.read(s.pointer, 0, 1)[0]);
            d.kemCt = SSTORE2.read(s.pointer, 1, KEM_CT_LEN);
            d.sealedNote = SSTORE2.read(s.pointer, 1 + KEM_CT_LEN, SEALED_NOTE_LEN);
            d.creatorMemo =
                SSTORE2.read(s.pointer, 1 + KEM_CT_LEN + SEALED_NOTE_LEN, len - 1 - KEM_CT_LEN - SEALED_NOTE_LEN);
        }
    }

    /// ZAP-0066: the number of delivery records.
    function poolDeliveryCount() public view returns (uint64) {
        return ZetherPoolStore.$().deliveryCount;
    }

    /// ZAP-0010, ZAP-0066: the record of `label` by named fields (all zero when none).
    function poolDeposit(bytes32 label) public view returns (ZetherPoolTypes.ZetherPoolDepositRecord memory r) {
        ZetherPoolStore.Deposit storage d = ZetherPoolStore.$().deposits[label];
        (r.depositor, r.leafIndex, r.depositIndex, r.source, r.excluded) =
        (d.depositor, d.leafIndex, d.depositIndex, d.source, d.excluded);
        if (d.source == ZetherPoolTypes.SOURCE_PUBLIC) {
            (r.denomination, r.salt) = (uint64(uint256(d.ref) >> 192), bytes16(d.ref << 64));
        } else {
            r.entryRef = d.ref;
        }
    }

    /// ZAP-0017: the next public-deposit nonce of `ua`.
    function poolNonce(bytes32 ua) public view returns (uint64) {
        return ZetherPoolStore.$().poolNonce[ua];
    }

    /// ZAP-0007, ZAP-0066: the note leaves `from` .. `from + n` (n ≤ 100, else `PageTooLarge`); a page past the end is short
    /// or empty.
    function poolLeaves(uint32 from, uint32 n) public view returns (bytes32[] memory r) {
        if (n > MAX_PAGE) revert IOpenFactory.PageTooLarge(n);
        ZetherPoolStore.Layout storage l = ZetherPoolStore.$();
        uint256 count = l.nextIndex;
        uint256 m = from >= count ? 0 : count - from < n ? count - from : n;
        r = new bytes32[](m);
        for (uint256 i; i < m; ++i) {
            r[i] = l.leaves[from + i];
        }
    }

    /// ZAP-0007: the note tree's next index.
    function poolNextIndex() public view returns (uint64) {
        return ZetherPoolStore.$().nextIndex;
    }

    /// ZAP-0007: the ring of the last 30 note roots and the number pushed.
    function poolRoots() public view returns (bytes32[30] memory roots, uint64 rootCount) {
        ZetherPoolStore.Layout storage l = ZetherPoolStore.$();
        return (l.roots, l.rootCount);
    }

    /// ZAP-0025 (§5.6): after the token's authority pair, in order: the pool on (`PoolDisabled`), `CHAIN_DERIVED`
    /// (`PoolFieldForMode`), `ref ≠ 0` (`RefRequired`), the label known (`LabelUnknown`), not excluded (`LabelExcluded`),
    /// `siblings` its association leaf's current path (`AssociationPathStale`); then the leaf at its `depositIndex` set
    /// to 0 (`_assocZero`: the frontier, the window restarted), `excluded`, `PoolLabelExcluded`. The label stays in
    /// `depositLabels`.
    function exclude(bytes32 label, bytes32 ref, bytes32[32] calldata siblings) public {
        ZetherPoolStore.Layout storage l = ZetherPoolStore.$();
        if (!l.poolOn) revert IZetherPool.PoolDisabled();
        if (l.associationMode != CHAIN_DERIVED) revert IZetherPool.PoolFieldForMode();
        if (ref == 0) revert IRegulatedToken.RefRequired();
        ZetherPoolStore.Deposit storage d = l.deposits[label];
        if (d.source == 0) revert IZetherPool.LabelUnknown();
        if (d.excluded) revert IZetherPool.LabelExcluded();
        _assocZero(d.depositIndex, label, siblings);
        d.excluded = true;
        emit IZetherPool.PoolLabelExcluded(label, ref);
    }

    /// ZAP-0012: the association window and the number of restarts.
    function poolAssocRoots() public view returns (bytes32[30] memory roots, uint32 window, uint32 assocEpoch) {
        ZetherPoolStore.Layout storage l = ZetherPoolStore.$();
        return (l.assocRoots, l.assocWindow, l.assocEpoch);
    }

    /// ZAP-0012, ZAP-0066: the labels at positions `from` .. `from + n` (n ≤ 100, else `PageTooLarge`) and their records; a
    /// page past the end is short or empty.
    function poolDeposits(uint32 from, uint32 n)
        public
        view
        returns (bytes32[] memory labels, ZetherPoolTypes.ZetherPoolDepositRecord[] memory records)
    {
        if (n > MAX_PAGE) revert IOpenFactory.PageTooLarge(n);
        ZetherPoolStore.Layout storage l = ZetherPoolStore.$();
        uint256 count = l.depositLabels.length;
        uint256 m = from >= count ? 0 : count - from < n ? count - from : n;
        (labels, records) = (new bytes32[](m), new ZetherPoolTypes.ZetherPoolDepositRecord[](m));
        for (uint256 i; i < m; ++i) {
            labels[i] = l.depositLabels[from + i];
            records[i] = poolDeposit(labels[i]);
        }
    }

    /// ZAP-0066, ZAP-0056: the spends at positions `from` .. `from + n` (n ≤ 100, else `PageTooLarge`) in landing order,
    /// each with its record, credit and link (all zero where none), and `spendCount`; a page past the end is short or
    /// empty.
    function poolSpends(uint32 from, uint32 n)
        public
        view
        returns (ZetherPoolTypes.ZetherPoolSpendRecord[] memory spends, uint64 spendCount)
    {
        if (n > MAX_PAGE) revert IOpenFactory.PageTooLarge(n);
        ZetherPoolStore.Layout storage l = ZetherPoolStore.$();
        spendCount = l.spendCount;
        uint256 m = from >= spendCount ? 0 : spendCount - from < n ? spendCount - from : n;
        spends = new ZetherPoolTypes.ZetherPoolSpendRecord[](m);
        for (uint256 i; i < m; ++i) {
            bytes32 nf = l.spends[from + i];
            spends[i].nullifier = nf;
            spends[i].record = poolNullifier(nf);
            spends[i].credit = poolCredit(nf);
            spends[i].link = poolAuditorLink(nf);
        }
    }

    /// ZAP-0012: the ring of the ASP's last 30 roots and the number posted.
    function poolAspRoots() public view returns (bytes32[30] memory roots, uint64 aspSeq) {
        ZetherPoolStore.Layout storage l = ZetherPoolStore.$();
        return (l.aspRoots, l.aspSeq);
    }

    /// ZAP-0026 (§5.6): the common checks (`PoolDisabled`, `Expired`), `NAMED_ASP` (`PoolFieldForMode`), `seq == aspSeq +
    /// 1` (`AspSeq`), `0 < root < r` (`NotAField`); then the root into slot `aspSeq mod 30` of the ring, `aspSeq = seq`,
    /// `PoolAspRoot`. Returns `aspUA` and the digest it signs; the token checks the signature after (controller call 26:
    /// a refusal reverts the push with the call).
    function setAspRoot(bytes32 root, uint64 seq, uint64 validUntilBlock, bytes32 separator)
        public
        returns (bytes32, bytes32)
    {
        poolOpen(validUntilBlock);
        ZetherPoolStore.Layout storage l = ZetherPoolStore.$();
        if (l.associationMode != NAMED_ASP) revert IZetherPool.PoolFieldForMode();
        if (seq != l.aspSeq + 1) revert IZetherPool.AspSeq();
        if (root == 0 || uint256(root) >= R) revert IZetherPool.NotAField();
        (l.aspRoots[l.aspSeq % WINDOW], l.aspSeq) = (root, seq);
        emit IZetherPool.PoolAspRoot(root, seq);
        return (l.aspUA, _aspRootDigest(Typed(separator, ChainEnvCode.chainUid()), root, seq, validUntilBlock));
    }

    /// ZAP-0012: the number of deposits.
    function poolDepositCount() public view returns (uint64) {
        return uint64(ZetherPoolStore.$().depositLabels.length);
    }

    // ------------------------------------------------------------------ the public deposit (ZAP-0017, ZAP-0018), module O

    /// ZAP-0017's first checks: the pool on (`PoolDisabled`), the entry's expiry (`Expired`), denominations listed
    /// (`PublicDepositsOff`). The token's `PAUSE` follows.
    function depositPublicOpen(uint64 validUntilBlock) public view {
        ZetherPoolStore.Layout storage l = ZetherPoolStore.$();
        if (!l.poolOn) revert IZetherPool.PoolDisabled();
        if (block.number > validUntilBlock) revert IZetherPool.Expired(validUntilBlock);
        if (l.denominations.length == 0) revert IZetherPool.PublicDepositsOff();
    }

    /// ZAP-0017's checks after `PAUSE`, in order: `denomination` listed (`DenominationUnknown`); within the room the
    /// cap leaves (`AmountOutOfRange(denomination, room)`, as `ZetherLib.shield`); `rightPair < r` (`NotAField`);
    /// `nonce == poolNonce[depositor]` (`PoolNonce`); the delivery (ZAP-0055); the label (ZAP-0024, `source` public, the
    /// nonce) computed and absent (`LabelTaken`). Returns the label.
    function depositPublicCheck(
        bytes32 depositor,
        uint64 denomination,
        bytes32 rightPair,
        uint64 nonce,
        ZetherPoolTypes.ZetherPoolDelivery calldata delivery
    ) public view returns (bytes32 label) {
        ZetherPoolStore.Layout storage l = ZetherPoolStore.$();
        uint64[] storage ds = l.denominations;
        uint256 i;
        while (i < ds.length && ds[i] != denomination) ++i;
        if (i == ds.length) revert IZetherPool.DenominationUnknown();
        ZetherLib.ZetherStorage storage z = ZetherLib.$();
        uint256 room = z.maxShielded - z.totalShielded;
        if (denomination > room) revert IZetherToken.AmountOutOfRange(denomination, room);
        if (uint256(rightPair) >= R) revert IZetherPool.NotAField();
        if (nonce != l.poolNonce[depositor]) revert IZetherPool.PoolNonce();
        _checkDelivery(delivery, l.ragequitMode == RAGEQUIT_CREATOR);
        label = _label(ChainEnvCode.chainUid(), address(this), depositor, ZetherPoolTypes.SOURCE_PUBLIC, nonce);
        if (l.deposits[label].source != 0) revert IZetherPool.LabelTaken();
    }

    /// ZAP-0018 (the units moved by the token first, `_poolMove`): `poolNonce[depositor]++`, `totalShielded +=
    /// denomination`, the leaf `hash2(LEAF, hash2(PAIR, denomination, label), rightPair)` computed here and inserted,
    /// the record (source public, `ref = denomination ‖ salt`), `depositLabels` appended, the association leaf under
    /// `CHAIN_DERIVED`, the delivery record, `PoolDeposited`.
    function depositPublicEffects(
        bytes32 depositor,
        uint64 denomination,
        bytes32 rightPair,
        bytes16 salt,
        bytes32 label,
        ZetherPoolTypes.ZetherPoolDelivery calldata delivery
    ) public {
        ZetherPoolStore.Layout storage l = ZetherPoolStore.$();
        ++l.poolNonce[depositor];
        ZetherLib.$().totalShielded += denomination;
        bytes32 leaf = bytes32(
            PoseidonBls.hash2(
                PoseidonBls.LEAF, PoseidonBls.hash2(PoseidonBls.PAIR, denomination, uint256(label)), uint256(rightPair)
            )
        );
        uint32 leafIndex = _insert(leaf);
        bytes32 ref = bytes32((uint256(denomination) << 192) | (uint256(uint128(salt)) << 64));
        l.deposits[label] = ZetherPoolStore.Deposit(
            depositor, ref, leafIndex, uint32(l.depositLabels.length), ZetherPoolTypes.SOURCE_PUBLIC, false
        );
        l.depositLabels.push(label);
        if (l.associationMode == CHAIN_DERIVED) _assocInsert(label);
        _storeDelivery(leafIndex, delivery);
        emit IZetherPool.PoolDeposited(label, depositor, leafIndex, ZetherPoolTypes.SOURCE_PUBLIC, bytes32(0));
    }

    // ------------------------------------------------------------------ the hidden deposit (ZAP-0015, ZAP-0016), module O
    // `depositHiddenAdmit`, `depositHiddenDigests` and `depositHiddenFinish` are forwarded by the token (CTR-ZTH-0094):
    // they read `mtxPoolDepositHidden`'s own arguments, a prefix of them by position, and a tail the token appends.

    /// The entries' common checks (§5): the pool on (`PoolDisabled`), the entry's expiry (`Expired`).
    function poolOpen(uint64 validUntilBlock) public view {
        if (!ZetherPoolStore.$().poolOn) revert IZetherPool.PoolDisabled();
        if (block.number > validUntilBlock) revert IZetherPool.Expired(validUntilBlock);
    }

    /// ZAP-0015 (2) and (3)'s registration: one leg (`PoolDepositLegs`) whose key is the sink (`PoolSinkKey`), no decoy
    /// fee (`PoolDecoyFee`); the depositor `toUA(t.yFrom)` a registered Zether UA (`AccountNotRegistered`). Returns it; the
    /// kind's admission hooks follow in the token.
    function depositHiddenAdmit(IZetherToken.ZetherMulti calldata t) public view returns (bytes32) {
        if (t.legs.length != 1) revert IZetherToken.PoolDepositLegs();
        if (keccak256(abi.encode(t.legs[0].yTo)) != keccak256(ZetherPoolStore.$().sinkKey)) {
            revert IZetherToken.PoolSinkKey();
        }
        if (t.decoyFee != 0) revert IZetherPool.PoolDecoyFee();
        ZetherTypes.UA ua = ZetherLib.uaOf(t.yFrom);
        if (!ZetherLib.registeredOn(ChainEnvCode.head().registry, ua)) revert IZetherToken.AccountNotRegistered(ua);
        return ZetherTypes.UA.unwrap(ua);
    }

    /// ZAP-0015 (4) to (6)'s digests: `leaf < r` (`NotAField`), the delivery (ZAP-0055); the label (ZAP-0024: source
    /// hidden, the transfer's own `sendCounter`) absent (`LabelTaken`); the transfer's cheap checks by `ZetherLib.preTransfer`
    /// (controller call 13: `accSeq`, `sendCounter`, `t.validUntilBlock`, directly before (6); no copy here); then the
    /// statement digest `D` and the signed digest, which the token hands to `requireAuthorized`. Tail: the token's domain
    /// separator.
    function depositHiddenDigests(
        IZetherToken.ZetherMulti calldata t,
        bytes calldata transferProof,
        bytes32 leaf,
        ZetherPoolTypes.ZetherPoolSigma calldata sigma,
        bytes calldata depositProof,
        ZetherPoolTypes.ZetherPoolDelivery calldata delivery,
        uint64 validUntilBlock
    ) public view returns (bytes32 label, bytes32 digest, bytes32 signed) {
        label = _hiddenLabel(t, leaf, delivery);
        bytes32 sh;
        (sh, digest) = _depositHiddenStatement(
            Typed(_tailWord(), ChainEnvCode.chainUid()),
            ZetherTypes.UA.unwrap(ZetherLib.uaOf(t.yFrom)),
            t,
            leaf,
            label,
            delivery,
            validUntilBlock
        );
        signed = _depositHiddenSigned(_tailWord(), sh, transferProof, sigma, depositProof);
    }

    /// ZAP-0015 (8) to (10) and ZAP-0016's pool effects, after the transfer: the deposit proof under the token's key 18
    /// with `(leaf, label, ctx = D mod r)` and `sigma.cCp` (`BadProof`, `PrecompileMissing`); the Σ link (`BadSigma`); the
    /// opening PoK of `sigma.cCp`, role 1 (`BadOpeningPok`); then the record (source hidden, `ref = entryRef`), the leaf,
    /// `depositLabels`, the association leaf under `CHAIN_DERIVED`, the delivery, `PoolDeposited`. Tail: `(label, D,
    /// entryRef)`.
    function depositHiddenFinish(
        IZetherToken.ZetherMulti calldata t,
        bytes calldata,
        bytes32 leaf,
        ZetherPoolTypes.ZetherPoolSigma calldata sigma,
        bytes calldata depositProof,
        ZetherPoolTypes.ZetherPoolDelivery calldata delivery
    ) public {
        Tail memory x = abi.decode(msg.data[msg.data.length - 96:], (Tail));
        IZetherPoolVerifier set = IZetherPoolVerifier(ChainEnvCode.dep(ENV_ZETHER_POOL));
        _depositVerify(set, leaf, x, sigma, depositProof);
        _depositLinks(set, t, leaf, x, sigma, depositProof);
        _depositHiddenEffects(t, leaf, x, delivery);
    }

    /// `depositHiddenFinish`'s tail: the label, the statement digest `D` and the transfer's `entryRef`.
    struct Tail {
        bytes32 label;
        bytes32 digest;
        bytes32 entryRef;
    }

    /// The last word of the forwarded calldata (the token's tail).
    function _tailWord() private pure returns (bytes32) {
        return bytes32(msg.data[msg.data.length - 32:]);
    }

    function _hiddenLabel(
        IZetherToken.ZetherMulti calldata t,
        bytes32 leaf,
        ZetherPoolTypes.ZetherPoolDelivery calldata delivery
    ) private view returns (bytes32 label) {
        if (uint256(leaf) >= R) revert IZetherPool.NotAField();
        ZetherPoolStore.Layout storage l = ZetherPoolStore.$();
        _checkDelivery(delivery, l.ragequitMode == RAGEQUIT_CREATOR);
        ZetherTypes.UA from = ZetherLib.uaOf(t.yFrom);
        label = _label(
            ChainEnvCode.chainUid(),
            address(this),
            ZetherTypes.UA.unwrap(from),
            ZetherPoolTypes.SOURCE_HIDDEN,
            t.sendCounter
        );
        if (l.deposits[label].source != 0) revert IZetherPool.LabelTaken();
        ZetherLib.ZetherStorage storage z = ZetherLib.$();
        ZetherLib.preTransfer(ZetherLib.acct(z.acct[from], z.p), t);
    }

    function _depositVerify(
        IZetherPoolVerifier set,
        bytes32 leaf,
        Tail memory w,
        ZetherPoolTypes.ZetherPoolSigma calldata sigma,
        bytes calldata proof
    ) private view {
        uint256[] memory x = new uint256[](3);
        (x[0], x[1], x[2]) = (uint256(leaf), uint256(w.label), _ctx(w.digest));
        IZetherToken.G1[] memory c = new IZetherToken.G1[](1);
        c[0] = sigma.cCp;
        set.verify(_depositId(), x, c, proof);
    }

    function _depositLinks(
        IZetherPoolVerifier set,
        IZetherToken.ZetherMulti calldata t,
        bytes32 leaf,
        Tail memory w,
        ZetherPoolTypes.ZetherPoolSigma calldata sigma,
        bytes calldata depositProof
    ) private view {
        DepositLinkStmt memory p;
        p.hPool = poolSink();
        (p.cOut, p.dOut) = (t.legs[0].cOut, t.dOut);
        (p.leaf, p.label, p.entryRef) = (leaf, w.label, w.entryRef);
        p.depositor = ZetherTypes.UA.unwrap(ZetherLib.uaOf(t.yFrom));
        Bases memory b = _keyBases(set, _depositId(), 0);
        Dom memory d = Dom(ChainEnvCode.chainUid(), block.chainid, address(this));
        ZetherPoolTypes.ZetherPoolSigma memory s = sigma;
        _verifyDepositSigma(d, w.digest, p, b, s);
        _verifyOpeningPok(d, w.digest, 1, keccak256(depositProof), b, s.cCp, s.pok);
    }

    /// ZAP-0009: key `id`'s bases from the tail of its digest preimage, `… ‖ u32be(m) ‖ (u8 role ‖ u32be j ‖ B_1) per
    /// column ‖ B_2 ‖ B_3`: `B_1` of the column `back` places before the last (133 B each), the shared `B_2`, `B_3`. The
    /// preimage is the one whose `sha256` the token checked at creation (`PoolKeyDigest`), so its layout is the pinned
    /// key's.
    function _keyBases(IZetherPoolVerifier set, uint8 id, uint256 back) private view returns (Bases memory b) {
        bytes memory k = set.keyBytes(id);
        uint256 n = k.length;
        (b.b1, b.b2, b.b3) = (_g1At(k, n - 384 - 133 * back), _g1At(k, n - 256), _g1At(k, n - 128));
    }

    function _g1At(bytes memory k, uint256 o) private pure returns (IZetherToken.G1 memory g) {
        assembly ("memory-safe") {
            let p := add(add(k, 32), o)
            mstore(g, mload(p))
            mstore(add(g, 32), mload(add(p, 32)))
            mstore(add(g, 64), mload(add(p, 64)))
            mstore(add(g, 96), mload(add(p, 96)))
        }
    }

    function _depositHiddenEffects(
        IZetherToken.ZetherMulti calldata t,
        bytes32 leaf,
        Tail memory w,
        ZetherPoolTypes.ZetherPoolDelivery calldata delivery
    ) private {
        (bytes32 label, bytes32 entryRef) = (w.label, w.entryRef);
        ZetherPoolStore.Layout storage l = ZetherPoolStore.$();
        bytes32 depositor = ZetherTypes.UA.unwrap(ZetherLib.uaOf(t.yFrom));
        uint32 leafIndex = _insert(leaf);
        l.deposits[label] = ZetherPoolStore.Deposit(
            depositor, entryRef, leafIndex, uint32(l.depositLabels.length), ZetherPoolTypes.SOURCE_HIDDEN, false
        );
        l.depositLabels.push(label);
        if (l.associationMode == CHAIN_DERIVED) _assocInsert(label);
        _storeDelivery(leafIndex, delivery);
        emit IZetherPool.PoolDeposited(label, depositor, leafIndex, ZetherPoolTypes.SOURCE_HIDDEN, entryRef);
    }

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
        bytes32 digest = _withdrawCtxDigest(_tailWord(), w, delivery, link, l.auditorLink);
        _withdrawVerify(l, w, link, _ctx(digest), proof);
        if (l.auditorLink) {
            Bases memory b = _keyBases(_set(), _withdrawId(false), 0);
            _linkSigma(digest, b, link);
            _linkKeep(l, w.nullifier, digest, b, link, proof);
        }
        _withdrawEffects(l, w, delivery);
    }

    /// ZAP-0013, ZAP-0066: the auditor link record of `nf` (its three statement points and `keyEpoch`); all zero when none.
    function poolAuditorLink(bytes32 nf) public view returns (ZetherPoolTypes.ZetherPoolAuditorLinkRecord memory r) {
        ZetherPoolStore.AuditorLink storage a = ZetherPoolStore.$().auditorLinks[nf];
        if (a.pointer == address(0)) return r;
        (r.cA, r.dA, r.cCp) = abi.decode(SSTORE2.read(a.pointer), (IZetherToken.G1, IZetherToken.G1, IZetherToken.G1));
        r.keyEpoch = a.keyEpoch;
    }

    /// ZAP-0008, ZAP-0066: the record of `nf` by named fields and its `withdrawMemos` word.
    function poolNullifier(bytes32 nf) public view returns (ZetherPoolTypes.ZetherPoolNullifierRecord memory r) {
        ZetherPoolStore.Layout storage l = ZetherPoolStore.$();
        uint256 x = l.nullifiers[nf];
        (r.kind, r.changeIndex, r.amount, r.fee) = (uint8(x), uint32(x >> 8), uint64(x >> 40), uint64(x >> 104));
        r.withdrawMemo = l.withdrawMemos[nf];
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
        (bool a, bool b) = (!_isO(credit.cWa), !_isO(credit.dWa));
        if (m == ZetherTypes.AuditorMode.FULL ? !(a && b) : m == ZetherTypes.AuditorMode.NONE ? a || b : a != b) {
            revert IZetherPool.PoolAuditorCopy();
        }
        if (_isO(credit.dW) || _isO(credit.cCpW)) revert IZetherPool.BadCredit();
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
        bytes32 digest = _withdrawHiddenCtxDigest(_tailWord(), w, credit, delivery, link, on);
        _withdrawHiddenVerify(l, w, credit.cCpW, link, _ctx(digest), proof);
        Bases memory b;
        if (on) {
            b = _keyBases(_set(), _withdrawId(true), 0);
            _linkSigma(digest, b, link);
        }
        IZetherToken.G1 memory yRcpt = _creditLinks(digest, on, w.recipient, credit, sigma, proof);
        if (on) _linkKeep(l, w.nullifier, digest, b, link, proof);
        _withdrawHiddenEffects(l, w, credit, delivery, yRcpt);
    }

    /// ZAP-0013, ZAP-0066: the credit record of `nf`: `R_w` (inline under `BUNDLE`, by its SSTORE2 pointer under
    /// `COMPACT`), `keyEpoch` and that epoch's auditor key; all zero when none.
    function poolCredit(bytes32 nf) public view returns (ZetherPoolTypes.ZetherPoolCreditRecord memory r) {
        ZetherPoolStore.Credit storage c = ZetherPoolStore.$().poolCredits[nf];
        bytes memory rw = c.pointer == address(0) ? c.record : SSTORE2.read(c.pointer);
        if (rw.length == 0) return r;
        (r.yRcpt, r.cW, r.dW, r.cWa, r.dWa) =
            abi.decode(rw, (IZetherToken.G1, IZetherToken.G1, IZetherToken.G1, IZetherToken.G1, IZetherToken.G1));
        uint32 e = c.keyEpoch;
        r.keyEpoch = e;
        ZetherLib.ZetherStorage storage z = ZetherLib.$();
        r.auditorKey = e == z.auditorEpoch ? z.auditorKey : z.auditorKeys[e];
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
        Bases memory b = _keyBases(_set(), _withdrawId(true), on ? 1 : 0);
        CreditLinkStmt memory st = _creditStmt(recipient);
        Dom memory d = _dom();
        ZetherPoolTypes.ZetherPoolCredit memory c = credit;
        ZetherPoolTypes.ZetherPoolCreditSigma memory s = sigma;
        _verifyCreditSigma(d, digest, st, b, c, s);
        _verifyOpeningPok(d, digest, 2, keccak256(proof), b, c.cCpW, s.pok);
        yRcpt = st.yRcpt;
    }

    /// The credit's statement: `Y_rcpt = keyOf(recipient)` (the registry's, never calldata), the token's auditor key
    /// (`O` without one) and its `auditorEpoch`.
    function _creditStmt(bytes32 recipient) private view returns (CreditLinkStmt memory st) {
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
    ) private view {
        bool assoc = l.associationMode != 0;
        uint256[] memory x = new uint256[](assoc ? 8 : 7);
        (x[0], x[1], x[2], x[3], x[4], x[5], x[6]) =
        (uint256(w.root), uint256(w.nullifier), uint256(w.changeLeaf), uint256(w.wMemo), w.fee, ctx, l.poolId);
        if (assoc) x[7] = uint256(w.aspRoot);
        IZetherToken.G1[] memory c = new IZetherToken.G1[](l.auditorLink ? 2 : 1);
        c[0] = cCpW;
        if (l.auditorLink) c[1] = link.cCp;
        _set().verify(_withdrawId(true), x, c, proof);
    }

    /// ZAP-0063: the nullifier's record `(3, changeIndex, 0, fee)`, `withdrawMemos[nf] = wMemo`, the spend log, the change
    /// leaf (a zero change too), its delivery; the credit record `R_w` (inline under `BUNDLE`, SSTORE2 under `COMPACT`)
    /// with the token's `auditorEpoch`; `(cW, dW)` into the recipient's pending (`pendingSeq + 1`); `totalShielded`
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
        _insert(w.changeLeaf);
        _storeDelivery(changeIndex, delivery);
        ZetherLib.ZetherStorage storage z = ZetherLib.$();
        bytes memory rw = abi.encode(yRcpt, credit.cW, credit.dW, credit.cWa, credit.dWa);
        ZetherPoolStore.Credit storage c = l.poolCredits[w.nullifier];
        c.keyEpoch = z.auditorEpoch;
        if (z.disclosureMode == ZetherTypes.DisclosureMode.COMPACT) c.pointer = SSTORE2.write(rw);
        else c.record = rw;
        z.totalShielded -= w.fee;
        ZetherLib._credit(z, ZetherTypes.UA.wrap(w.recipient), abi.encode(credit.cW), abi.encode(credit.dW));
        emit IZetherPool.PoolWithdrawnHidden(w.nullifier, w.recipient, w.relayer, w.fee, changeIndex);
    }

    // ------------------------------------------------------------------ the ragequit (ZAP-0022, ZAP-0023), module O
    // `ragequitChecks` and `ragequitFinish` are forwarded by the token (CTR-ZTH-0094): they read `mtxPoolRagequit`'s own
    // arguments, a prefix of them by position, and a tail word the token appends.

    /// ZAP-0022's checks before the signature, in order (no `PAUSE`, no hook): the pool on (`PoolDisabled`), the expiry
    /// (`Expired`), the label's record (`LabelUnknown`), `leafIndex < nextIndex` (`LeafUnknown`; no `TreeFull`: nothing is
    /// inserted, ZAP-0069), `nullifier < r` (`NotAField`), unspent (`NullifierSpent`). Returns the recorded depositor, the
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
        poolOpen(validUntilBlock);
        ZetherPoolStore.Layout storage l = ZetherPoolStore.$();
        depositor = l.deposits[label].depositor;
        if (l.deposits[label].source == 0) revert IZetherPool.LabelUnknown();
        if (leafIndex >= l.nextIndex) revert IZetherPool.LeafUnknown();
        if (uint256(nullifier) >= R) revert IZetherPool.NotAField();
        if (l.nullifiers[nullifier] != 0) revert IZetherPool.NullifierSpent();
        bytes32 sh;
        (sh, digest) = _ragequitStatement(
            Typed(_tailWord(), ChainEnvCode.chainUid()), label, leafIndex, amount, nullifier, validUntilBlock
        );
        signed = _ragequitSigned(_tailWord(), sh, proof);
    }

    /// ZAP-0022's proof and ZAP-0023's effects: the proof under the ragequit key with `(leaves[leafIndex], leafIndex,
    /// label, amount, nullifier, poolId, ctx)` (`BadProof`, `PrecompileMissing`), the leaf read from state; then the
    /// nullifier's record (kind 2, `(2, 0, amount, 0)`), the spend log, nothing inserted; the payout by the label's source:
    /// hidden `[amount]G` into the depositor's pending, public `totalShielded -= amount` (the token moves the units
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
            _ctx(_tailWord())
        );
        IZetherPoolVerifier(ChainEnvCode.dep(ENV_ZETHER_POOL)).verify(_ragequitId(), x, new IZetherToken.G1[](0), proof);
        l.nullifiers[nullifier] = ZetherPoolTypes.SPEND_RAGEQUIT | (uint256(amount) << 40);
        l.spends[l.spendCount++] = nullifier;
        ZetherPoolStore.Deposit storage d = l.deposits[label];
        source = d.source;
        ZetherLib.ZetherStorage storage z = ZetherLib.$();
        if (source == ZetherPoolTypes.SOURCE_PUBLIC) {
            z.totalShielded -= amount;
        } else {
            ZetherLib._credit(z, ZetherTypes.UA.wrap(d.depositor), ZetherLib._ver().g1MulBase(amount), "");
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
    ) private view {
        if (uint256(nullifier) >= R || uint256(changeLeaf) >= R || uint256(word) >= R) revert IZetherPool.NotAField();
        ZetherPoolStore.Layout storage l = ZetherPoolStore.$();
        if (l.nextIndex >> DEPTH != 0) revert IZetherPool.TreeFull();
        if (!_rootKnown(root)) revert IZetherPool.UnknownRoot();
        _checkAspRoot(l, aspRoot);
        if (l.nullifiers[nullifier] != 0) revert IZetherPool.NullifierSpent();
        bool creator = l.ragequitMode == RAGEQUIT_CREATOR;
        if (!creator && !_deliveryEmpty(delivery)) revert IZetherPool.DeliveryForbidden();
        _checkDelivery(delivery, creator);
        _checkLinkShape(l, link);
    }

    function _checkAspRoot(ZetherPoolStore.Layout storage l, bytes32 aspRoot) private view {
        uint8 m = l.associationMode;
        if (m == 0) {
            if (aspRoot != 0) revert IZetherPool.AspRootForbidden();
        } else if (m == CHAIN_DERIVED
                ? !_inWindow(l.assocRoots, l.assocWindow, aspRoot)
                : !_inWindow(l.aspRoots, l.aspSeq, aspRoot)) {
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
    function _linkSigma(bytes32 digest, Bases memory b, ZetherPoolTypes.ZetherPoolAuditorLink calldata link)
        private
        view
    {
        ZetherLib.ZetherStorage storage z = ZetherLib.$();
        uint32 epoch = z.auditorEpoch;
        Dom memory d = _dom();
        ZetherPoolTypes.ZetherPoolAuditorLink memory m = link;
        _verifyAuditorLink(d, digest, abi.decode(z.auditorKey, (IZetherToken.G1)), epoch, b, m);
    }

    /// ZAP-0067, ZAP-0013: the opening PoK of `link.cCp` (role 3) over the proof's hash; the record `C_a ‖ D_a ‖ C_cp`
    /// (384 B) by SSTORE2 with the token's `auditorEpoch`.
    function _linkKeep(
        ZetherPoolStore.Layout storage l,
        bytes32 nf,
        bytes32 digest,
        Bases memory b,
        ZetherPoolTypes.ZetherPoolAuditorLink calldata link,
        bytes calldata proof
    ) private {
        Dom memory d = _dom();
        ZetherPoolTypes.ZetherPoolAuditorLink memory m = link;
        uint32 epoch = ZetherLib.$().auditorEpoch;
        _verifyOpeningPok(d, digest, 3, keccak256(proof), b, m.cCp, m.pok);
        l.auditorLinks[nf] = ZetherPoolStore.AuditorLink(SSTORE2.write(abi.encode(m.cA, m.dA, m.cCp)), epoch);
    }

    /// The token's verifier set (`ENV_ZETHER_POOL`) and the Σ transcripts' domain.
    function _set() private view returns (IZetherPoolVerifier) {
        return IZetherPoolVerifier(ChainEnvCode.dep(ENV_ZETHER_POOL));
    }

    function _dom() private view returns (Dom memory) {
        return Dom(ChainEnvCode.chainUid(), block.chainid, address(this));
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
        _set().verify(_withdrawId(false), x, c, proof);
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
        _insert(w.changeLeaf);
        _storeDelivery(changeIndex, delivery);
        ZetherLib.ZetherStorage storage z = ZetherLib.$();
        if (w.leg == ZetherPoolTypes.LEG_PUBLIC) {
            z.totalShielded -= uint256(w.amount) + w.fee;
        } else {
            z.totalShielded -= w.fee;
            ZetherLib._credit(z, ZetherTypes.UA.wrap(w.recipient), ZetherLib._ver().g1MulBase(w.amount), "");
        }
        emit IZetherPool.PoolWithdrawn(w.nullifier, w.leg, w.recipient, w.amount, w.relayer, w.fee, changeIndex);
    }

    /// ZAP-0055: the one empty form, `kemScheme` 0 with every field empty.
    function _deliveryEmpty(ZetherPoolTypes.ZetherPoolDelivery calldata d) internal pure returns (bool) {
        return d.kemScheme == 0 && d.kemCt.length == 0 && d.sealedNote.length == 0 && d.creatorMemo.length == 0;
    }

    /// ZAP-0055: `bytes32(0)` for the one empty form, else `keccak256(abi.encode(d))`.
    function _deliveryHash(ZetherPoolTypes.ZetherPoolDelivery calldata d) internal pure returns (bytes32) {
        if (_deliveryEmpty(d)) return bytes32(0);
        return keccak256(abi.encode(d));
    }

    /// ZAP-0055: the empty form, or `kemScheme` 1 with `kemCt` 1,600 B, `sealedNote` 93 B and `creatorMemo` 49 B under
    /// `CREATOR` (`creator`), none under `LINEAGE`; anything else `DeliveryMalformed`. Lengths only: the contract never
    /// opens a delivery, and no field names the recipient.
    function _checkDelivery(ZetherPoolTypes.ZetherPoolDelivery calldata d, bool creator) internal pure {
        if (_deliveryEmpty(d)) return;
        if (
            d.kemScheme != KEM_SCHEME_MLKEM || d.kemCt.length != KEM_CT_LEN || d.sealedNote.length != SEALED_NOTE_LEN
                || d.creatorMemo.length != (creator ? CREATOR_MEMO_LEN : 0)
        ) revert IZetherPool.DeliveryMalformed();
    }

    /// ZAP-0011: a checked delivery for leaf `leafIndex` stored by SSTORE2 under the next index; the empty form stores no
    /// record (self-deposits and own change notes need none, ZAP-0053).
    function _storeDelivery(uint32 leafIndex, ZetherPoolTypes.ZetherPoolDelivery calldata d) internal {
        if (_deliveryEmpty(d)) return;
        ZetherPoolStore.Layout storage l = ZetherPoolStore.$();
        address ptr = SSTORE2.write(abi.encodePacked(d.kemScheme, d.kemCt, d.sealedNote, d.creatorMemo));
        l.deliveries[l.deliveryCount++] = ZetherPoolStore.Delivery(leafIndex, ptr);
    }

    // ------------------------------------------------------------------ typed structs (§5, ZAP-0019, ZAP-0061, ZAP-0085)
    // Every builder takes the entry's bytes and nested objects and hashes them itself: no caller-supplied hash.

    /// ZAP-0019, ZAP-0061: the context word of a statement digest.
    function _ctx(bytes32 statementDigest) internal pure returns (uint256) {
        return uint256(statementDigest) % R;
    }

    /// ZAP-0019: `keccak256(abi.encode(link.cA, link.dA, link.cCp))` when the token's link is on, else 0; the Σ
    /// commitments, responses and PoK are outside it.
    function _auditorLinkHash(ZetherPoolTypes.ZetherPoolAuditorLink calldata link, bool on)
        internal
        pure
        returns (bytes32)
    {
        return on ? keccak256(abi.encode(link.cA, link.dA, link.cCp)) : bytes32(0);
    }

    /// §5.1: the hidden deposit's statement, its struct hash and digest; `transfer` is `ZetherLib.hashMulti(t)`, the
    /// struct hash the transfer entries sign.
    function _depositHiddenStatement(
        Typed memory d,
        bytes32 depositor,
        IZetherToken.ZetherMulti calldata t,
        bytes32 leaf,
        bytes32 label,
        ZetherPoolTypes.ZetherPoolDelivery calldata delivery,
        uint64 validUntilBlock
    ) internal pure returns (bytes32 structHash, bytes32 digest) {
        structHash = keccak256(
            bytes.concat(
                abi.encode(TH_DEPOSIT_HIDDEN_STATEMENT, d.chainUid, depositor, ZetherLib.hashMulti(t), leaf),
                abi.encode(label, _deliveryHash(delivery), validUntilBlock)
            )
        );
        digest = MessageHashUtils.toTypedDataHash(d.separator, structHash);
    }

    /// §5.1: the depositor's signed digest over its statement (`statementHash`, `_depositHiddenStatement`'s) and the
    /// hashes of the transfer proof, the Σ link and the deposit proof.
    function _depositHiddenSigned(
        bytes32 separator,
        bytes32 statementHash,
        bytes calldata transferProof,
        ZetherPoolTypes.ZetherPoolSigma calldata sigma,
        bytes calldata depositProof
    ) internal pure returns (bytes32) {
        return MessageHashUtils.toTypedDataHash(
            separator,
            keccak256(
                abi.encode(
                    TH_DEPOSIT_HIDDEN,
                    statementHash,
                    keccak256(transferProof),
                    keccak256(abi.encode(sigma)),
                    keccak256(depositProof)
                )
            )
        );
    }

    /// §5.2: the public deposit's signed digest.
    function _depositPublicDigest(
        Typed memory d,
        bytes32 depositor,
        uint64 denomination,
        bytes32 rightPair,
        bytes16 salt,
        uint64 nonce,
        ZetherPoolTypes.ZetherPoolDelivery calldata delivery,
        uint64 validUntilBlock
    ) internal pure returns (bytes32) {
        return MessageHashUtils.toTypedDataHash(
            d.separator,
            keccak256(
                bytes.concat(
                    abi.encode(TH_DEPOSIT_PUBLIC, d.chainUid, depositor, denomination, rightPair),
                    abi.encode(salt, nonce, _deliveryHash(delivery), validUntilBlock)
                )
            )
        );
    }

    /// ZAP-0019: the withdraw's statement digest (unsigned; `w.chainUid` checked equal to the token's before).
    function _withdrawCtxDigest(
        bytes32 separator,
        ZetherPoolTypes.ZetherPoolWithdraw calldata w,
        ZetherPoolTypes.ZetherPoolDelivery calldata delivery,
        ZetherPoolTypes.ZetherPoolAuditorLink calldata link,
        bool linkOn
    ) internal pure returns (bytes32) {
        return MessageHashUtils.toTypedDataHash(
            separator,
            keccak256(
                abi.encode(
                    TH_WITHDRAW_CTX,
                    keccak256(abi.encode(TH_WITHDRAW, w)),
                    _deliveryHash(delivery),
                    _auditorLinkHash(link, linkOn)
                )
            )
        );
    }

    /// ZAP-0061: the hidden-amount withdraw's statement digest; `creditHash = keccak256(abi.encode(credit))`.
    function _withdrawHiddenCtxDigest(
        bytes32 separator,
        ZetherPoolTypes.ZetherPoolWithdrawHidden calldata w,
        ZetherPoolTypes.ZetherPoolCredit calldata credit,
        ZetherPoolTypes.ZetherPoolDelivery calldata delivery,
        ZetherPoolTypes.ZetherPoolAuditorLink calldata link,
        bool linkOn
    ) internal pure returns (bytes32) {
        return MessageHashUtils.toTypedDataHash(
            separator,
            keccak256(
                abi.encode(
                    TH_WITHDRAW_HIDDEN_CTX,
                    keccak256(abi.encode(TH_WITHDRAW_HIDDEN, w)),
                    keccak256(abi.encode(credit)),
                    _deliveryHash(delivery),
                    _auditorLinkHash(link, linkOn)
                )
            )
        );
    }

    /// §5.4: the ragequit's statement, its struct hash and digest.
    function _ragequitStatement(
        Typed memory d,
        bytes32 label,
        uint32 leafIndex,
        uint64 amount,
        bytes32 nullifier,
        uint64 validUntilBlock
    ) internal pure returns (bytes32 structHash, bytes32 digest) {
        structHash = keccak256(
            abi.encode(TH_RAGEQUIT_STATEMENT, d.chainUid, label, leafIndex, amount, nullifier, validUntilBlock)
        );
        digest = MessageHashUtils.toTypedDataHash(d.separator, structHash);
    }

    /// §5.4: the depositor's signed digest over its statement and the proof's hash.
    function _ragequitSigned(bytes32 separator, bytes32 statementHash, bytes calldata proof)
        internal
        pure
        returns (bytes32)
    {
        return MessageHashUtils.toTypedDataHash(
            separator, keccak256(abi.encode(TH_RAGEQUIT, statementHash, keccak256(proof)))
        );
    }

    /// ZAP-0026: the ASP's signed digest of a root.
    function _aspRootDigest(Typed memory d, bytes32 root, uint64 seq, uint64 validUntilBlock)
        internal
        pure
        returns (bytes32)
    {
        return MessageHashUtils.toTypedDataHash(
            d.separator, keccak256(abi.encode(TH_ASP_ROOT, d.chainUid, root, seq, validUntilBlock))
        );
    }

    /// ZAP-0002's `CUSTOM` refusals, in its order, each `PoolConfigInvalid(<field>)`.
    function _checkCustom(IFactoryToken.ZetherPoolConfig memory z, uint8 kind, uint256 maxShielded, uint8 auditorMode)
        private
        view
    {
        uint64[] memory d = z.denominations;
        if (d.length > MAX_DENOMINATIONS) revert IFactoryToken.PoolConfigInvalid(2);
        for (uint256 i; i < d.length; ++i) {
            if (d[i] == 0 || d[i] > maxShielded || (i != 0 && d[i] <= d[i - 1])) {
                revert IFactoryToken.PoolConfigInvalid(2);
            }
        }
        if (z.ragequitMode > 1) revert IFactoryToken.PoolConfigInvalid(3);
        if (z.auditorLink && auditorMode == 0) revert IFactoryToken.PoolConfigInvalid(4); // auditorMode NONE
        bool plain = kind == TokenStore.KIND_NORMAL_ZETHER || kind == TokenStore.KIND_WRAPPED_ZETHER;
        if (z.associationMode > NAMED_ASP || (z.associationMode == CHAIN_DERIVED && plain)) {
            revert IFactoryToken.PoolConfigInvalid(5);
        }
        if (z.associationMode == CHAIN_DERIVED && z.ragequitMode == 0) revert IFactoryToken.PoolConfigInvalid(3);
        if (
            (z.aspUA != 0) != (z.associationMode == NAMED_ASP)
                || (z.aspUA != 0 && IUARegistry(ChainEnvCode.registry()).kindOf(z.aspUA) == 0)
        ) {
            revert IFactoryToken.PoolConfigInvalid(6);
        }
        if (z.depositProofSystem > 1) revert IFactoryToken.PoolConfigInvalid(7);
    }

    /// ZAP-0002, PWR-0002: the set's probe, called only with `probeGas()` present (read by an ordinary call; its failure
    /// reverts) and forwarding all gas; a failed call or an answer other than one word is `ProbeGasLow`, never false.
    function _supported(IZetherPoolVerifier set) private view returns (bool) {
        uint256 need = set.probeGas();
        if (gasleft() < need) revert IZetherPool.ProbeGasLow(gasleft());
        (bool ok, bytes memory r) = address(set).staticcall(abi.encodeCall(set.isSupportedOnThisChain, ()));
        if (!ok || r.length != 32) revert IZetherPool.ProbeGasLow(gasleft());
        return abi.decode(r, (uint256)) == 1;
    }

    /// ZAP-0003, ZAP-0007, ZAP-0012: the empty note root in the window from creation; under `CHAIN_DERIVED` the empty
    /// association root too.
    function _initTrees(bool association) internal {
        ZetherPoolStore.Layout storage l = ZetherPoolStore.$();
        bytes32 empty = bytes32(PoseidonBls.zero(DEPTH));
        _pushRoot(l, empty);
        if (association) (l.assocRoots[0], l.assocWindow) = (empty, 1);
    }

    /// ZAP-0007: appends `leaf` (`< r`, `NotAField`) at `nextIndex` (`TreeFull` at `2^32`, ZAP-0069), keeps it in
    /// `leaves`, and pushes the new root.
    function _insert(bytes32 leaf) internal returns (uint32 index) {
        ZetherPoolStore.Layout storage l = ZetherPoolStore.$();
        uint256 i = l.nextIndex;
        bytes32 root = _append(l.frontier, leaf, i);
        l.leaves[i] = leaf;
        l.nextIndex = uint64(i + 1);
        _pushRoot(l, root);
        return uint32(i);
    }

    /// ZAP-0007: one of the last `min(rootCount, 30)` note roots pushed; a slot never written is never known.
    function _rootKnown(bytes32 root) internal view returns (bool) {
        ZetherPoolStore.Layout storage l = ZetherPoolStore.$();
        return _inWindow(l.roots, l.rootCount, root);
    }

    /// ZAP-0012: the association leaf `hash2(ASSOC, label, 0)` at the label's position, the last of `depositLabels`
    /// (the caller has pushed it), and its root pushed into the association window.
    function _assocInsert(bytes32 label) internal {
        ZetherPoolStore.Layout storage l = ZetherPoolStore.$();
        bytes32 leaf = bytes32(PoseidonBls.hash2(PoseidonBls.ASSOC, uint256(label), 0));
        bytes32 root = _append(l.assocFrontier, leaf, l.depositLabels.length - 1);
        uint32 w = l.assocWindow;
        (l.assocRoots[w % WINDOW], l.assocWindow) = (root, w + 1);
    }

    /// ZAP-0012: one of the association roots pushed since the last restart (at most 30).
    function _assocRootKnown(bytes32 root) internal view returns (bool) {
        ZetherPoolStore.Layout storage l = ZetherPoolStore.$();
        return _inWindow(l.assocRoots, l.assocWindow, root);
    }

    /// ZAP-0025: sets the association leaf of `label` at position `i` to 0. `siblings` lead from that leaf to the
    /// current association root (`AssociationPathStale`, nothing written); the frontier entry at level `ℓ` is rewritten
    /// with the new path's node exactly when it holds that node, `(i >> ℓ) == (((assocNext − 1) >> ℓ) & ~1)`; the
    /// window restarts with the new root alone (`assocEpoch + 1`).
    function _assocZero(uint32 i, bytes32 label, bytes32[32] calldata siblings) internal returns (bytes32 root) {
        ZetherPoolStore.Layout storage l = ZetherPoolStore.$();
        uint256[32] memory s;
        for (uint256 h; h < DEPTH; ++h) {
            s[h] = uint256(siblings[h]);
        }
        uint256 leaf = PoseidonBls.hash2(PoseidonBls.ASSOC, uint256(label), 0);
        (uint256 old,) = PoseidonBls.rootOf(leaf, i, s);
        uint32 w = l.assocWindow;
        if (w == 0 || bytes32(old) != l.assocRoots[(w - 1) % WINDOW]) revert IZetherPool.AssociationPathStale();
        (uint256 r, uint256[32] memory nodes) = PoseidonBls.rootOf(0, i, s);
        uint256 last = l.depositLabels.length - 1;
        for (uint256 h; h < DEPTH; ++h) {
            if ((uint256(i) >> h) == ((last >> h) & ~uint256(1))) l.assocFrontier[h] = bytes32(nodes[h]);
        }
        root = bytes32(r);
        (l.assocRoots[0], l.assocWindow) = (root, 1);
        ++l.assocEpoch;
    }

    /// ZAP-0005: `H_pool = hash_to_curve(chainUid ‖ token(20), DST)`, a 128-byte EIP-2537 G1 nobody knows the log of.
    function _sinkKey(bytes32 chainUid, address token) internal view returns (bytes memory) {
        return HashToCurve.hashToG1(abi.encodePacked(chainUid, token), ZetherPoolTypes.SINK_DST);
    }

    /// ZAP-0006: `keccak256(abi.encode(POOL_ID_TAG, chainUid, token)) >> 34`, 222 bits (`index + 2^32·poolId < r`).
    function _poolId(bytes32 chainUid, address token) internal pure returns (uint256) {
        return uint256(keccak256(abi.encode(ZetherPoolTypes.POOL_ID_TAG, chainUid, token))) >> 34;
    }

    /// ZAP-0024: the contract's label, `keccak256(abi.encode(LABEL_TAG, chainUid, token, depositor, source, nonce)) mod
    /// r`; `source` 1 hidden, 2 public; `nonce` the transfer's `sendCounter` (hidden) or `poolNonce` (public).
    function _label(bytes32 chainUid, address token, bytes32 depositor, uint8 source, uint64 nonce)
        internal
        pure
        returns (bytes32)
    {
        return bytes32(
            uint256(keccak256(abi.encode(ZetherPoolTypes.LABEL_TAG, chainUid, token, depositor, source, nonce)))
                % ZetherPoolTypes.R
        );
    }

    // ------------------------------------------------------------------ keys (ZAP-0009)

    /// A withdraw's `circuitId`: `8 hidden + 4 ragequitMode + 2 association + auditorLink`, association 1 under
    /// `CHAIN_DERIVED` or `NAMED_ASP`.
    function _withdrawId(bool hidden) internal view returns (uint8) {
        ZetherPoolStore.Layout storage l = ZetherPoolStore.$();
        return (hidden ? 8 : 0) + 4 * l.ragequitMode + (l.associationMode != 0 ? 2 : 0) + (l.auditorLink ? 1 : 0);
    }

    /// A ragequit's `circuitId`: `16 + ragequitMode`.
    function _ragequitId() internal view returns (uint8) {
        return 16 + ZetherPoolStore.$().ragequitMode;
    }

    /// The deposit's `circuitId`: 18, CP-PLONK (circuit 19, LegoGroth16, is PLANNED).
    function _depositId() internal pure returns (uint8) {
        return 18;
    }

    /// The token's own check of its keys: `sha256` of the bytes the set serves against the set's pinned digest, never
    /// the key library's report (`PoolKeyDigest`).
    function _checkKeys(IZetherPoolVerifier set, uint8[4] memory ids) internal view {
        for (uint256 i; i < 4; ++i) {
            if (sha256(set.keyBytes(ids[i])) != set.POOL_KEY_DIGESTS(ids[i])) revert IZetherPool.PoolKeyDigest(ids[i]);
        }
    }

    // ------------------------------------------------------------------ Σ links and opening PoKs

    /// ZAP-0039: `zV·G + zS·H_pool == a1 + e·C_out`, `zV·B_1 + zR0·B_2 + zR1·B_3 == a2 + e·cCp`; `cCp`, `a1`, `a2` not
    /// `O`; every scalar `< r`; `e ≠ 0` (`BadSigma`). The statement's points are the entry's to check.
    function _verifyDepositSigma(
        Dom memory d,
        bytes32 stmt,
        DepositLinkStmt memory p,
        Bases memory b,
        ZetherPoolTypes.ZetherPoolSigma memory s
    ) internal view {
        if (_isO(s.cCp) || _isO(s.a1) || _isO(s.a2)) revert IZetherPool.BadSigma();
        if (s.zV >= R || s.zS >= R || s.zR0 >= R || s.zR1 >= R) revert IZetherPool.BadSigma();
        uint256 e = _nonZero(_e(_depositState(d, stmt, p, b, s)), IZetherPool.BadSigma.selector);
        if (!_eq2(_g(), s.zV, p.hPool, s.zS, s.a1, e, p.cOut)) revert IZetherPool.BadSigma();
        if (!_eqB(b, s.zV, s.zR0, s.zR1, s.a2, e, s.cCp)) revert IZetherPool.BadSigma();
    }

    /// ZAP-0040: `zL·G + zT·Y_a == a2 + e·cA`, `zT·G == a1 + e·dA`, `zL·B_1 + zR0·B_2 + zR1·B_3 == a3 + e·cCp`; no point
    /// `O`; every scalar `< r`; `e ≠ 0` (`BadAuditorLink`).
    function _verifyAuditorLink(
        Dom memory d,
        bytes32 stmt,
        IZetherToken.G1 memory yA,
        uint64 keyEpoch,
        Bases memory b,
        ZetherPoolTypes.ZetherPoolAuditorLink memory l
    ) internal view {
        if (_isO(l.cA) || _isO(l.dA) || _isO(l.cCp) || _isO(l.a1) || _isO(l.a2) || _isO(l.a3)) {
            revert IZetherPool.BadAuditorLink();
        }
        if (l.zL >= R || l.zT >= R || l.zR0 >= R || l.zR1 >= R) revert IZetherPool.BadAuditorLink();
        uint256 e = _nonZero(_e(_auditState(d, stmt, yA, keyEpoch, b, l)), IZetherPool.BadAuditorLink.selector);
        if (!_eq2(_g(), l.zL, yA, l.zT, l.a2, e, l.cA)) revert IZetherPool.BadAuditorLink();
        if (!_eq1(_g(), l.zT, l.a1, e, l.dA)) revert IZetherPool.BadAuditorLink();
        if (!_eqB(b, l.zL, l.zR0, l.zR1, l.a3, e, l.cCp)) revert IZetherPool.BadAuditorLink();
    }

    /// ZAP-0065: `zW·G + zS·Y_rcpt == a2 + e·cW`, `zS·G == a1 + e·dW`, with the auditor copy `zW·G + zT·Y_a == a4 + e·cWa`
    /// and `zT·G == a3 + e·dWa`, `zW·B_1 + zR0·B_2 + zR1·B_3 == a5 + e·cCpW`. The copy is there when `cWa` or `dWa` is
    /// not `O`, and then all four of `cWa`, `dWa`, `a3`, `a4` are not `O`; without it `cWa = dWa = a3 = a4 = O`,
    /// `zT = 0` and `Y_a` is absorbed as `O`; no other point `O`; every scalar `< r`; `e ≠ 0` (`BadCreditSigma`).
    function _verifyCreditSigma(
        Dom memory d,
        bytes32 stmt,
        CreditLinkStmt memory w,
        Bases memory b,
        ZetherPoolTypes.ZetherPoolCredit memory c,
        ZetherPoolTypes.ZetherPoolCreditSigma memory s
    ) internal view {
        bool copy = _creditShape(c, s);
        if (s.zW >= R || s.zS >= R || s.zT >= R || s.zR0 >= R || s.zR1 >= R) revert IZetherPool.BadCreditSigma();
        uint256 e = _nonZero(_e(_creditState(d, stmt, w, b, c, s)), IZetherPool.BadCreditSigma.selector);
        if (!_eq2(_g(), s.zW, w.yRcpt, s.zS, s.a2, e, c.cW)) revert IZetherPool.BadCreditSigma();
        if (!_eq1(_g(), s.zS, s.a1, e, c.dW)) revert IZetherPool.BadCreditSigma();
        if (copy && !_eq2(_g(), s.zW, w.yA, s.zT, s.a4, e, c.cWa)) revert IZetherPool.BadCreditSigma();
        if (copy && !_eq1(_g(), s.zT, s.a3, e, c.dWa)) revert IZetherPool.BadCreditSigma();
        if (!_eqB(b, s.zW, s.zR0, s.zR1, s.a5, e, c.cCpW)) revert IZetherPool.BadCreditSigma();
    }

    /// ZAP-0067: `zV·B_1 + zR0·B_2 + zR1·B_3 == a + e·cCp`, `cCp` and `a` not `O`, every scalar `< r`, `e ≠ 0`
    /// (`BadOpeningPok`); `role` 1 the deposit's `v`, 2 the withdraw's `w`, 3 its `label`; `proofHash` the `keccak256`
    /// of the proof bytes that use `cCp`.
    function _verifyOpeningPok(
        Dom memory d,
        bytes32 stmt,
        uint8 role,
        bytes32 proofHash,
        Bases memory b,
        IZetherToken.G1 memory cCp,
        ZetherPoolTypes.ZetherPoolOpeningPok memory pok
    ) internal view {
        if (_isO(cCp) || _isO(pok.a)) revert IZetherPool.BadOpeningPok();
        if (pok.zV >= R || pok.zR0 >= R || pok.zR1 >= R) revert IZetherPool.BadOpeningPok();
        uint256 e = _nonZero(_e(_pokState(d, stmt, role, proofHash, b, cCp, pok)), IZetherPool.BadOpeningPok.selector);
        if (!_eqB(b, pok.zV, pok.zR0, pok.zR1, pok.a, e, cCp)) revert IZetherPool.BadOpeningPok();
    }

    /// Whether the credit carries the auditor copy, its identities checked (`BadCreditSigma`).
    function _creditShape(ZetherPoolTypes.ZetherPoolCredit memory c, ZetherPoolTypes.ZetherPoolCreditSigma memory s)
        private
        pure
        returns (bool copy)
    {
        if (_isO(c.cW) || _isO(c.dW) || _isO(c.cCpW) || _isO(s.a1) || _isO(s.a2) || _isO(s.a5)) {
            revert IZetherPool.BadCreditSigma();
        }
        copy = !_isO(c.cWa) || !_isO(c.dWa);
        bool shape =
            copy ? !_isO(c.cWa) && !_isO(c.dWa) && !_isO(s.a3) && !_isO(s.a4) : _isO(s.a3) && _isO(s.a4) && s.zT == 0;
        if (!shape) revert IZetherPool.BadCreditSigma();
    }

    // ---- the transcripts (ZAP-0070): zether.md §5's absorb / challenge, `init` = keccak256 of the init string

    function _depositState(
        Dom memory d,
        bytes32 stmt,
        DepositLinkStmt memory p,
        Bases memory b,
        ZetherPoolTypes.ZetherPoolSigma memory s
    ) internal pure returns (bytes32 st) {
        st = _head("SCAAS-ZETHER-POOL-SIGMA-V1", d, stmt);
        st = _pt(st, "G", _g());
        st = _pt(st, "H_pool", p.hPool);
        st = _bases(st, b);
        st = _pt(st, "C_out", p.cOut);
        st = _pt(st, "D_out", p.dOut);
        st = _pt(st, "cCp", s.cCp);
        st = ZetherTranscript.absorb(st, "leaf", abi.encodePacked(p.leaf));
        st = ZetherTranscript.absorb(st, "label", abi.encodePacked(p.label));
        st = ZetherTranscript.absorb(st, "depositor", abi.encodePacked(p.depositor));
        st = ZetherTranscript.absorb(st, "entryRef", abi.encodePacked(p.entryRef));
        st = _pt(st, "a1", s.a1);
        st = _pt(st, "a2", s.a2);
    }

    function _auditState(
        Dom memory d,
        bytes32 stmt,
        IZetherToken.G1 memory yA,
        uint64 keyEpoch,
        Bases memory b,
        ZetherPoolTypes.ZetherPoolAuditorLink memory l
    ) internal pure returns (bytes32 st) {
        st = _head("SCAAS-ZETHER-POOL-AUDIT-V1", d, stmt);
        st = _pt(st, "G", _g());
        st = _pt(st, "Y_a", yA);
        st = ZetherTranscript.absorb(st, "keyEpoch", abi.encodePacked(keyEpoch));
        st = _bases(st, b);
        st = _pt(st, "cA", l.cA);
        st = _pt(st, "dA", l.dA);
        st = _pt(st, "cCp", l.cCp);
        st = _pt(st, "a1", l.a1);
        st = _pt(st, "a2", l.a2);
        st = _pt(st, "a3", l.a3);
    }

    /// `Y_a` absorbed when the credit carries the auditor copy, else `O`.
    function _creditState(
        Dom memory d,
        bytes32 stmt,
        CreditLinkStmt memory w,
        Bases memory b,
        ZetherPoolTypes.ZetherPoolCredit memory c,
        ZetherPoolTypes.ZetherPoolCreditSigma memory s
    ) internal pure returns (bytes32 st) {
        st = _head("SCAAS-ZETHER-POOL-CREDIT-V1", d, stmt);
        st = _pt(st, "G", _g());
        st = _pt(st, "Y_rcpt", w.yRcpt);
        st = ZetherTranscript.absorb(st, "recipient", abi.encodePacked(w.recipient));
        IZetherToken.G1 memory o;
        st = _pt(st, "Y_a", _isO(c.cWa) && _isO(c.dWa) ? o : w.yA);
        st = ZetherTranscript.absorb(st, "keyEpoch", abi.encodePacked(w.keyEpoch));
        st = _bases(st, b);
        st = _pt(st, "cW", c.cW);
        st = _pt(st, "dW", c.dW);
        st = _pt(st, "cWa", c.cWa);
        st = _pt(st, "dWa", c.dWa);
        st = _pt(st, "cCpW", c.cCpW);
        st = _pt(st, "a1", s.a1);
        st = _pt(st, "a2", s.a2);
        st = _pt(st, "a3", s.a3);
        st = _pt(st, "a4", s.a4);
        st = _pt(st, "a5", s.a5);
    }

    function _pokState(
        Dom memory d,
        bytes32 stmt,
        uint8 role,
        bytes32 proofHash,
        Bases memory b,
        IZetherToken.G1 memory cCp,
        ZetherPoolTypes.ZetherPoolOpeningPok memory pok
    ) internal pure returns (bytes32 st) {
        st = _head("SCAAS-ZETHER-POOL-OPENING-V1", d, stmt);
        st = ZetherTranscript.absorb(st, "role", abi.encodePacked(role));
        st = ZetherTranscript.absorb(st, "proof", abi.encodePacked(proofHash));
        st = _bases(st, b);
        st = _pt(st, "cCp", cCp);
        st = _pt(st, "a", pok.a);
    }

    /// `e ≠ 0`, else `err` (ZAP-0070: the challenge refused at 0).
    function _nonZero(uint256 e, bytes4 err) internal pure returns (uint256) {
        if (e == 0) {
            assembly ("memory-safe") {
                mstore(0, err)
                revert(0, 4)
            }
        }
        return e;
    }

    /// `init`, then `chainUid` (bytes32), `chainid` (u256be), the token (addr20), the statement digest unreduced.
    function _head(string memory init, Dom memory d, bytes32 stmt) private pure returns (bytes32 st) {
        st = keccak256(bytes(init));
        st = ZetherTranscript.absorb(st, "chainUid", abi.encodePacked(d.chainUid));
        st = ZetherTranscript.absorb(st, "chainid", abi.encodePacked(d.chainId));
        st = ZetherTranscript.absorb(st, "token", abi.encodePacked(d.token));
        st = ZetherTranscript.absorb(st, "stmt", abi.encodePacked(stmt));
    }

    function _bases(bytes32 st, Bases memory b) private pure returns (bytes32) {
        return _pt(_pt(_pt(st, "B1", b.b1), "B2", b.b2), "B3", b.b3);
    }

    function _pt(bytes32 st, string memory label, IZetherToken.G1 memory p) private pure returns (bytes32) {
        return ZetherTranscript.absorb(st, label, abi.encodePacked(p.x0, p.x1, p.y0, p.y1));
    }

    function _e(bytes32 st) private pure returns (uint256 e) {
        (, e) = ZetherTranscript.challenge(st, "e", R);
    }

    // ---- the equations: `Σ z_i·P_i − a − e·X == O`, one G1MSM each (EIP-2537's subgroup check on every point)

    function _eq1(IZetherToken.G1 memory p1, uint256 z1, IZetherToken.G1 memory a, uint256 e, IZetherToken.G1 memory x)
        private
        view
        returns (bool)
    {
        IZetherToken.G1[] memory p = new IZetherToken.G1[](3);
        uint256[] memory z = new uint256[](3);
        (p[0], z[0]) = (p1, z1);
        return _msmZero(p, z, a, e, x);
    }

    function _eq2(
        IZetherToken.G1 memory p1,
        uint256 z1,
        IZetherToken.G1 memory p2,
        uint256 z2,
        IZetherToken.G1 memory a,
        uint256 e,
        IZetherToken.G1 memory x
    ) private view returns (bool) {
        IZetherToken.G1[] memory p = new IZetherToken.G1[](4);
        uint256[] memory z = new uint256[](4);
        (p[0], z[0], p[1], z[1]) = (p1, z1, p2, z2);
        return _msmZero(p, z, a, e, x);
    }

    function _eqB(
        Bases memory b,
        uint256 z1,
        uint256 z2,
        uint256 z3,
        IZetherToken.G1 memory a,
        uint256 e,
        IZetherToken.G1 memory x
    ) private view returns (bool) {
        IZetherToken.G1[] memory p = new IZetherToken.G1[](5);
        uint256[] memory z = new uint256[](5);
        (p[0], z[0], p[1], z[1], p[2], z[2]) = (b.b1, z1, b.b2, z2, b.b3, z3);
        return _msmZero(p, z, a, e, x);
    }

    /// The last two slots of `p` / `z` take `a` (scalar `r − 1`) and `x` (scalar `r − e`); true iff the precompile
    /// answers 128 zero bytes. A refused point, or a chain without the precompile, is false.
    function _msmZero(
        IZetherToken.G1[] memory p,
        uint256[] memory z,
        IZetherToken.G1 memory a,
        uint256 e,
        IZetherToken.G1 memory x
    ) private view returns (bool zero) {
        uint256 n = p.length;
        (p[n - 2], z[n - 2], p[n - 1], z[n - 1]) = (a, R - 1, x, R - e);
        bytes memory input = new bytes(160 * n);
        assembly ("memory-safe") {
            for { let i := 0 } lt(i, n) { i := add(i, 1) } {
                let d := add(add(input, 32), mul(i, 160))
                mcopy(d, mload(add(add(p, 32), mul(i, 32))), 128)
                mstore(add(d, 128), mload(add(add(z, 32), mul(i, 32))))
            }
            let out := mload(0x40)
            let ok := staticcall(gas(), 0x0c, add(input, 32), mul(160, n), out, 128)
            zero := and(
                and(ok, eq(returndatasize(), 128)),
                iszero(or(or(mload(out), mload(add(out, 32))), or(mload(add(out, 64)), mload(add(out, 96)))))
            )
        }
    }

    function _isO(IZetherToken.G1 memory p) private pure returns (bool) {
        return p.x0 | p.x1 | p.y0 | p.y1 == 0;
    }

    /// The BLS12-381 G1 generator in EIP-2537's form.
    function _g() private pure returns (IZetherToken.G1 memory) {
        return IZetherToken.G1(
            0x0000000000000000000000000000000017f1d3a73197d7942695638c4fa9ac0f,
            0xc3688c4f9774b905a14e3a3f171bac586c55e83ff97a1aeffb3af00adb22c6bb,
            0x0000000000000000000000000000000008b3f481e3aaa0f1a09e30ed741d8ae4,
            0xfcf5e095d5d00af600db18cb2c04b3edd03cc744a2888ae40caa232946c5e7e1
        );
    }

    /// `leaf` at `index` against `frontier`: only the right-level entries are read (a left level ignores its entry),
    /// only the left-level entries written.
    function _append(bytes32[32] storage frontier, bytes32 leaf, uint256 index) private returns (bytes32) {
        uint256[32] memory f;
        for (uint256 h; h < DEPTH; ++h) {
            if ((index >> h) & 1 == 1) f[h] = uint256(frontier[h]);
        }
        (uint256 root, uint256[32] memory next) = PoseidonBls.insert(uint256(leaf), index, f);
        for (uint256 h; h < DEPTH; ++h) {
            if ((index >> h) & 1 == 0) frontier[h] = bytes32(next[h]);
        }
        return bytes32(root);
    }

    function _pushRoot(ZetherPoolStore.Layout storage l, bytes32 root) private {
        uint64 n = l.rootCount;
        (l.roots[n % WINDOW], l.rootCount) = (root, n + 1);
    }

    function _inWindow(bytes32[30] storage ring, uint256 pushed, bytes32 root) private view returns (bool) {
        uint256 n = pushed < WINDOW ? pushed : WINDOW;
        for (uint256 k; k < n; ++k) {
            if (ring[k] == root) return true;
        }
        return false;
    }
}
