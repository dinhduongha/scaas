// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {SigCheck} from "../common/SigCheck.sol";
import {SSTORE2} from "../common/SSTORE2.sol";
import {IUARegistry} from "./IUARegistry.sol";
import {IUAPopVerifier} from "./IUAVerifier.sol";
import {UAKinds} from "./UAKinds.sol";
import {UAStore} from "./UAStore.sol";
import {PqUA} from "./PqUA.sol";
import {PqzSet} from "../pqz/PqzSet.sol";
import {BlsMultiKeyData} from "./BlsMultiKeyData.sol";
import {UARegistryCoreLib} from "./UARegistryCoreLib.sol";
import {UAPayKem} from "./UAPayKem.sol";

/// @title `UARegistry`'s registration library (owner 2026-11-19, candidate (2) of the registry library split, by domain): every
///        `register` form (accounts.md §1.8 steps 1–8) and the registration-bound helpers `UARegistryAuxLib` runs by a nested
///        DELEGATECALL (`keyUa`, `pqzHolder`, `msigBound`, `pqzProof`), with the `msig` registration bound. Moved verbatim from
///        `UARegistryCoreLib`, which keeps the authorization and verify paths: the step-6 PoP runs there by one nested
///        DELEGATECALL (`_lib` to `UARegistryCoreLib.portableOk`), the core's small `internal` helpers (the appended words, the
///        getters, `_msigBytes`, `_memberSig`, `_pqEligible`) are compiled in. Run by DELEGATECALL from the registry's thin
///        entry (`_lib`, the same four appended words), so `address(this)` is the registry and the storage is its
///        `UAStore.Layout`; same check order, same stored bytes, same events and errors as in `UARegistryCoreLib` before the
///        split. Called directly every entry reverts (solc's library call protection; none is `view` or `pure`). UNAUDITED.
library UARegistryRegLib {
    /// `UARegistry.UAConfig(0)`: the core library this one is linked to has no code.
    error UAConfig(uint16 kind);

    /// @notice Registration bound for `msig` (register step 4): gas per member beyond its cap — MemberSig decoding,
    ///         `uaOf`, `uaMessage`, the member's key read from its record (CTR-UA-0033: the key bytes only, never the
    ///         member's `pop`, so the figure does not depend on how the member registered), the call or the gen-1
    ///         hand-off, cold accounts (measured worst, cold under `--isolate`: 28,544 for a member handed to gen 1,
    ///         21,224 for a derived member here), plus what the caller must hold for the largest cap (400 k / 63 + 5 k):
    ///         39,893, rounded up (35,000 before CTR-UA-0033: 19,987 + 11,349 = 31,336). Also added in `_membersWorst`:
    ///         `(held - 400 k) / 63` for the largest held member cap above 400 k, and for each member gen 2 hands to gen 1 the hold gen 2 keeps
    ///         around that call (the member counts `cap + cap / 63 + SigCheck.GAS_MARGIN`; gen 1 holds again
    ///         inside). `UAGas.t.sol` `test_T_GAS_msigAtBudget` authorizes msigs
    ///         registered exactly at `verifyBudget` within `verifyBudget`. `test_T_GAS_msigPqAtBudget` covers PQ signatures
    ///         (8 x `slhdsa128s`, 7,856 B each, + 1 clone, exactly at the bound 12,020,873; least frame gas 11,875,412,
    ///         145 k spare): no per-kind size term (review2 C4-2).
    uint256 internal constant MSIG_MEMBER_GAS = 45_000;
    /// CTR-UA-0037: the accepted bits' cold read, once per authorization and not per member, so a term of `_membersWorst` of its own:
    /// measured +2,236 (`requireAuthorized`, `msig` 2-of-2, 49,634 -> 51,870, `UARegistrySplit.t.sol` `test_gasHotPath`), rounded up.
    /// Without it a member of 400 k handed to gen 1, at the bound, starves (`test_T_GAS_msigAtBudget`). CTR-UA-0044 (TODO 3ze): and the
    /// current structure, once per `msig` level (its pointer, the enabled word): measured +783 (`UARegistryCoreLibMsig.t.sol`
    /// `test_gasHotPath`, 2-of-2, 52,185 -> 52,968); 2,500 -> 3,500 (gen 2 case 1 of `test_T_GAS_msigAtBudget` was 512 short at 2,500).
    uint256 internal constant MSIG_ACCEPTED_GAS = 3_500;
    /// Spec 2026-11-19-registry-verify-only-kinds §4 (P3): one generation of the walk `holderOf` between a generation and the holder of
    /// a member it does not hold. Plan Task 15 (`UAVerifyOnlyGas.t.sol` test_T_GAS_voConsumer_perDepth, cold, isolated): one
    /// further generation on the consumer path costs 12,410 (a miss: about 10,600 a hop at depth 16, `UARegistryLine.t.sol` 37,016 at
    /// depth 4); 10,000 -> 13,100 (12,410 x 1.05, rounded up to 100).
    uint256 internal constant LINE_HOP_GAS = 13_100;
    /// The reads of a verify-only member's record at its holder on the consumer path (`UARegistryCoreLib._voCheck`): `keyOf` of a
    /// stored kind, a classical member's registration key data, or the key form 1 cache pointers, with this generation's library
    /// entry and its own walk. Measured in `UARegistryHardBound.t.sol` (`test_voMember_readsWithinConstant`).
    uint256 internal constant VO_READ_GAS = 60_000;
    /// Spec 2026-11-19-registry-verify-only-kinds §4 (owner P9, P15), the hard bound by `txGasCap` (`_hard`). Its consumer mode
    /// reserves this for the consumer's own operation beside the registry's check: measured (`MtxCtx.t.sol`
    /// `test_consumerReserve_transferBesideCheck`, cold, regular + EIP-8037 state) an `mldsa65` UA's `mtxExecuteTransfer` with a fee
    /// 558,872 less the same `requireAuthorized` alone 248,728: 310,144, rounded up (first figure; a dearer consumer operation fails
    /// while a verify-only precompile gives no answer, §5).
    uint256 internal constant UA_CONSUMER_RESERVE_GAS = 350_000;
    /// The write mode's registration row (W1, M10 b): a `registerMsig` of 16 EOA slots (the most a registration takes, no
    /// attributes: a PQZ key is the debit bound's, M2), regular gas with intrinsic and calldata (`UARegistryMsigUpdate.t.sol`
    /// `test_gas_registerRowModel`): 317,415 with this bound's own reads (246,560 before them), rounded up. Regular gas only: EIP-8037 caps the regular dimension by EIP-7825's
    /// `TX_MAX_GAS_LIMIT`, the state gas (1,800,810 here) is the block's. Row 13's constants count both (unchanged, the safe side).
    uint256 internal constant MSIG_REGISTER_GAS = 350_000;
    /// The write mode's `setPqzKey` row, a PQ-eligible structure only: the largest PQZ key of the four sets (22,528 B) by two
    /// `mldsa65` members on a mock (`test_gas_pqzKeyWriteRowModel`): regular 1,510,296, already at the EIP-7976 floor of 64 gas a
    /// byte; the key's calldata raised from 16 to 64 once more (+1,081,344) makes 2,591,640, an upper bound and no measurement (state
    /// gas 36,306,900, the block's). At the floor the figure does not show what version 0's store appends to the rotation list (CTR-UA-0078): 22,439 regular
    /// (`PqzRotationLists.t.sol` `test_gas_append`), added, and 2,048 for an `msig`'s version tag: rounded up.
    uint256 internal constant PQZ_KEY_WRITE_GAS = 2_620_000;
    /// CTR-UA-0044 row 13 (TODO 3ze): what an `updateMsig` costs beyond its authorization (`_membersWorst`), so that a target whose
    /// next update would not fit the registry's `txGasCap` is refused: `MSIG_UPDATE_GAS` once (intrinsic, the fixed calldata, the nested
    /// DELEGATECALLs, the typed digest, the blob's CREATE and its 45 fixed bytes of EIP-8037 state gas), `MSIG_UPDATE_SLOT_GAS` per
    /// slot of the target (its 96 calldata bytes, its 36 blob bytes of state gas, its checks and hashing; an update that appends
    /// pays its own uniqueness walk on top and fits or not by itself). Measured (`test_gas_updateRowModel`, `--isolate`, regular +
    /// EIP-8037 state, an update of the same count signed by two EOAs): 3 slots 551,292, 16 slots 1,310,222, 64 slots 4,245,434, 256
    /// slots 16,000,442: 61,209 a slot, 367,665 fixed; rounded up to 62,000 and 400,000 (first figures, 600,000 / 60,000 estimated).
    /// CTR-UA-0074 (owner 2026-11-25): the blob names the one before it, 20 more fixed bytes (65 with the 45 above). Measured again:
    /// 3 slots 551,292 -> 600,606, 16 slots 1,310,222 -> 1,369,932, 64 slots 4,245,434 -> 4,276,034, 256 slots 16,000,442 ->
    /// 16,031,042: 61,087 a slot, 417,345 fixed; 400,000 -> 450,000.
    uint256 internal constant MSIG_UPDATE_GAS = 450_000;
    uint256 internal constant MSIG_UPDATE_SLOT_GAS = 62_000;
    /// Row 13, per enabled `msig` slot of the target (Fable P2-2): the bound reads that member's structure three times (`_worst`,
    /// `_pqEligible`, `_authBytes`), walking every slot of it. Measured (`test_gas_updateOverWideInners`): an update over four inner
    /// `msig`s of 250 slots each, 2,590,626 against 1,879,236 without this term, 177,848 an inner; rounded up for 256 slots. A
    /// gen-1 inner on gen 2 (read through `msigOf` + `msigStateOf`) is not measured.
    uint256 internal constant MSIG_UPDATE_INNER_GAS = 250_000;
    /// The bound walkers' levels (CTR-UA-0044 MM-14): `INNER` a member `msig`'s own structure; `LENIENT` its own `msig` slots sign
    /// nothing and are left out (an update or a key write over a member that changed since), else they revert
    /// `UAMemberUnknown` (registration, and a slot an update appends or re-enables: `UARegistryAuxLib`'s row 10).
    uint256 internal constant INNER = 1;
    uint256 internal constant LENIENT = 2;
    /// The hard bound's two modes (§4, P9): `FALLBACK` a verify-only member at this generation's cap, its reads and its holder's
    /// path (the no-answer case of §5); `WRITE` every member held elsewhere at its holder's path only (W1).
    uint256 internal constant FALLBACK = 4;
    uint256 internal constant WRITE = 8;
    /// `keccak256("")`: the hash of an empty proof, refused as a `pqzPopHash` (ruling A6-m).
    bytes32 internal constant EMPTY_PROOF_HASH = keccak256("");

    // ----- register (accounts.md §1.8 steps 1–8, UA-8) -----

    /// Registers `keyData` of a single-key `kind` with its attributes (accounts.md §1.8, UA-8 P2); `UAPoP` when the PoP
    /// fails. The structure `msig` registers through `registerMsig` only (`UAKeyData(kind)` here: its PoP is a
    /// `MemberSig[]`); `webauthn-p256` / MuSig2 / FROST also through their packed key data, next to `registerWebAuthn` /
    /// `registerMuSig2` / `registerFrost` (owner 2026-10-31; TS-D13): same bytes, same id, same record.
    function register(
        uint16 kind,
        bytes calldata keyData,
        IUARegistry.UAAttrs calldata attrs,
        bytes calldata pop,
        bytes calldata pqzPop
    ) external returns (bytes32 ua) {
        if (kind == UAKinds.MSIG) revert IUARegistry.UAKeyData(kind);
        return _register(kind, keyData, attrs, pop, new IUARegistry.MemberSig[](0), pqzPop);
    }

    /// TS-D13: `register` of a `webauthn-p256` key from its fields (`x ‖ y ‖ rpIdHash` assembled here).
    function registerWebAuthn(
        IUARegistry.WebAuthnKey calldata key,
        IUARegistry.UAAttrs calldata attrs,
        bytes calldata pop,
        bytes calldata pqzPop
    ) external returns (bytes32 ua) {
        return _register(
            UAKinds.WEBAUTHN_P256,
            abi.encodePacked(key.x, key.y, key.rpIdHash),
            attrs,
            pop,
            new IUARegistry.MemberSig[](0),
            pqzPop
        );
    }

    /// TS-D13: `register` of a MuSig2 group key from its points (`aggKey ‖ u16 n ‖ n × key` assembled here).
    function registerMuSig2(
        uint16 kind,
        IUARegistry.MuSig2Key calldata key,
        IUARegistry.UAAttrs calldata attrs,
        bytes calldata pop,
        bytes calldata pqzPop
    ) external returns (bytes32 ua) {
        if (kind != UAKinds.MUSIG2_SECP256K1 && kind != UAKinds.MUSIG2_BN254) {
            revert IUARegistry.UAKeyData(kind);
        }
        _step1(kind); // before the key's fields (step 2)
        uint256 size = UAStore.vkLength(kind);
        bytes[] calldata m = key.memberKeys;
        bytes memory d = abi.encodePacked(_point(kind, key.aggKey, size), uint16(m.length));
        for (uint256 i; i < m.length; ++i) {
            d = bytes.concat(d, _point(kind, m[i], size));
        }
        return _register(kind, d, attrs, pop, new IUARegistry.MemberSig[](0), pqzPop);
    }

    /// TS-D13: `register` of a FROST group key from its fields (`groupKey ‖ u16 t ‖ u16 n ‖ n × (t commitments ‖ r ‖ z)`
    /// assembled here; each member has exactly `threshold` commitments).
    function registerFrost(
        uint16 kind,
        IUARegistry.FrostKey calldata key,
        IUARegistry.UAAttrs calldata attrs,
        bytes calldata pop,
        bytes calldata pqzPop
    ) external returns (bytes32 ua) {
        if (kind != UAKinds.FROST_SECP256K1 && kind != UAKinds.FROST_BN254) {
            revert IUARegistry.UAKeyData(kind);
        }
        _step1(kind); // before the key's fields (step 2)
        IUARegistry.FrostMember[] calldata m = key.members;
        bytes memory d =
            abi.encodePacked(_point(kind, key.groupKey, UAStore.vkLength(kind)), key.threshold, uint16(m.length));
        for (uint256 i; i < m.length; ++i) {
            d = bytes.concat(d, _frostMember(kind, m[i], key.threshold));
        }
        return _register(kind, d, attrs, pop, new IUARegistry.MemberSig[](0), pqzPop);
    }

    /// `register` of a `bls12381-multi` key from its fields (spec 2026-11-19-bls12381-multi §2: `aggKey ‖ u16 threshold ‖ u16 n ‖
    /// n × (key ‖ u16 weight)` assembled here, each point 256 bytes; the rest is `validateKeyData`'s, on the assembled bytes).
    function registerBlsMulti(
        IUARegistry.BlsMultiKey calldata key,
        IUARegistry.UAAttrs calldata attrs,
        bytes calldata pop,
        bytes calldata pqzPop
    ) external returns (bytes32 ua) {
        uint16 kind = UAKinds.BLS12381_MULTI;
        _step1(kind); // before the key's fields (step 2)
        IUARegistry.BlsMultiMember[] calldata m = key.members;
        bytes memory d = new bytes(260 + 258 * m.length); // one allocation: n ≤ 64 members of 258 B
        _put(d, 0, _point(kind, key.aggKey, 256), key.threshold);
        d[258] = bytes1(uint8(m.length >> 8));
        d[259] = bytes1(uint8(m.length));
        for (uint256 i; i < m.length; ++i) {
            _put(d, 260 + 258 * i, _point(kind, m[i].key, 256), m[i].weight);
        }
        return _register(kind, d, attrs, pop, new IUARegistry.MemberSig[](0), pqzPop);
    }

    /// `d[o:o + 256] = p` (256 bytes), `d[o + 256:o + 258] = w` big-endian.
    function _put(bytes memory d, uint256 o, bytes calldata p, uint16 w) private pure {
        assembly ("memory-safe") {
            let at := add(add(d, 32), o)
            calldatacopy(at, p.offset, 256)
            mstore8(add(at, 256), shr(8, w))
            mstore8(add(at, 257), and(w, 0xff))
        }
    }

    /// One FROST member's bytes `t commitments ‖ r ‖ z` (exactly `t` commitments).
    function _frostMember(uint16 kind, IUARegistry.FrostMember calldata m, uint256 t)
        internal
        pure
        returns (bytes memory d)
    {
        uint256 size = UAStore.vkLength(kind);
        if (m.commitments.length != t) revert IUARegistry.UAKeyData(kind);
        for (uint256 j; j < t; ++j) {
            d = bytes.concat(d, _point(kind, m.commitments[j], size));
        }
        d = bytes.concat(d, _point(kind, m.r, size), m.z);
    }

    /// One point of a typed key: exactly `size` bytes (its validity is `validateKeyData`'s, on the assembled bytes).
    function _point(uint16 kind, bytes calldata p, uint256 size) internal pure returns (bytes calldata) {
        if (p.length != size) revert IUARegistry.UAKeyData(kind);
        return p;
    }

    /// TS-D10: `register` of an `msig` from its typed structure (the CTR-UA-0009 bytes assembled here) and its typed
    /// member signatures (stored as `abi.encode(pop)`, "" for none).
    function registerMsig(
        IUARegistry.MsigStructure calldata structure,
        IUARegistry.UAAttrs calldata attrs,
        IUARegistry.MemberSig[] calldata pop,
        bytes calldata pqzPop
    ) external returns (bytes32 ua) {
        IUARegistry.MsigMember[] calldata m = structure.members;
        bytes memory d = abi.encodePacked(structure.threshold, uint16(m.length));
        for (uint256 i; i < m.length; ++i) {
            d = bytes.concat(d, abi.encodePacked(m[i].kind, m[i].id, m[i].weight));
        }
        return _register(UAKinds.MSIG, d, attrs, "", pop, pqzPop);
    }

    /// Steps 1–8. `sig` (single keys) or `members` (an msig) is the PoP; the stored `pop` is `sig`, or
    /// `abi.encode(members)` ("" for none).
    function _register(
        uint16 kind,
        bytes memory d,
        IUARegistry.UAAttrs calldata attrs,
        bytes memory sig,
        IUARegistry.MemberSig[] memory members,
        bytes calldata pqzPop
    ) internal returns (bytes32 ua) {
        UAStore.Layout storage s = UAStore.layout();
        bytes32 kh;
        (ua, kh) = _identify(kind, d); // 1–4
        _consent(kind, d, ua, attrs, sig, members, pqzPop); // 5–7
        bytes memory pop = members.length != 0 ? abi.encode(members) : sig;
        // owner 2026-11-03: an `msig` keeps `keccak256(pop)`, not its bytes; each slot's bytes go in `UAMemberSig`, its hash in state
        _record(ua, kind, d, kh, attrs, members.length != 0 ? abi.encodePacked(keccak256(pop)) : pop); // 8
        // CTR-UA-0037: a slot that signed the `pop` agreed; an empty `pop` writes nothing
        if (members.length != 0) {
            uint256 bits;
            for (uint256 i; i < members.length; ++i) {
                IUARegistry.MemberSig memory m = members[i];
                bits |= 1 << m.index;
                UARegistryCoreLib._memberSig(
                    ua,
                    d,
                    m.index,
                    UAKinds.PURPOSE_POP_V2,
                    // CTR-UA-0074: an `msig` member's list, then its version tag (nothing at version 0)
                    m.members.length == 0 ? m.sig : bytes.concat(abi.encode(m.members), m.sig)
                );
            }
            s.accepted[ua] = bits;
            s.popSlots[ua] = bits; // CTR-UA-0033 Change 2026-11-08: the `pop`'s own slots, never moved by `acceptMembership`
        }
        (uint8 q, uint8 k) = (UAStore.checked(s.pqzKey[ua][0].proven), UAStore.checked(s.kem[ua][0].length != 0));
        emit IUARegistry.UARegistered(ua, kind, d, _bare(attrs), keccak256(pop), pqzPop, UAKinds.CHECKED_CHAIN, q, k);
        _entries(kind, d, ua, attrs.paymentKems);
    }

    /// `attrs` without its payment KEM entries, as `UARegistered` carries it and `registrationOf` returns it (ZAP-0054,
    /// controller calls 88 and 101: the entries are the payment KEM store's, each with its own `UAPaymentKemSet`).
    function _bare(IUARegistry.UAAttrs calldata a) private pure returns (IUARegistry.UAAttrs memory b) {
        (b.pqzKey, b.pqzPopHash, b.kem, b.kemPkHash) = (a.pqzKey, a.pqzPopHash, a.kem, a.kemPkHash);
    }

    /// ZAP-0054 (plan 2026-12-05-pqz-anonymity-l2 Task 25c): after the record is stored (an `msig`'s `pop` slots accepted
    /// first, CTR-UA-0037), each payment KEM entry in array order through `setPaymentKemKey`'s checks and effects (`UAPayKem`;
    /// its signature by `portableOk` under `PURPOSE_PAYMENT_KEM`), at most one per family (`PaymentKemFamily`). Outside the
    /// PoP (controller call 86); any refusal reverts the whole registration.
    function _entries(uint16 kind, bytes memory d, bytes32 ua, IUARegistry.UAPaymentKemAttr[] calldata es) private {
        uint256 seen;
        for (uint256 i; i < es.length; ++i) {
            uint8 f = es[i].family;
            if ((seen >> f) & 1 != 0) revert IUARegistry.PaymentKemFamily(f);
            seen |= 1 << f;
            _entry(kind, d, ua, es[i]);
        }
    }

    function _entry(uint16 kind, bytes memory d, bytes32 ua, IUARegistry.UAPaymentKemAttr calldata e) private {
        (bytes memory kemPk, bytes32 rd) = UAPayKem.check(ua, e.family, e.version, e.kem);
        // controller call 87: a classical-dominant `msig` has no slot that signs a portable record
        if (kind == UAKinds.MSIG && e.sig.members.length == 0) revert IUARegistry.UAUnauthorized(ua);
        bytes memory ok = _lib(
            abi.encodeWithSelector(
                UARegistryCoreLib.portableOk.selector, kind, d, ua, UAKinds.PURPOSE_PAYMENT_KEM, rd, e.sig
            )
        );
        if (!abi.decode(ok, (bool))) revert IUARegistry.UAUnauthorized(ua);
        UAPayKem.store(ua, e.family, e.version, kemPk, UAPayKem.sigBytes(e.sig));
    }

    /// Steps 5–7: the attributes, the PoP over the registration digest (`UAPoP`), the PQZ key (and its proof).
    function _consent(
        uint16 kind,
        bytes memory d,
        bytes32 ua,
        IUARegistry.UAAttrs calldata attrs,
        bytes memory sig,
        IUARegistry.MemberSig[] memory members,
        bytes calldata pqzPop
    ) internal {
        (bytes32 record, bytes32 h) = _attrs(kind, d, ua, attrs, pqzPop); // 5
        bytes32 rd = UAKinds.portableDigest(UAKinds.registrationHash(record, attrs.pqzPopHash));
        if (!_popOk(kind, d, ua, rd, sig, members)) {
            // 6
            _notCached(UARegistryCoreLib._cfgKind(), kind, ua);
            revert IUARegistry.UAPoP();
        }
        _pqzAttach(ua, attrs, pqzPop, h, UAKinds.portableDigest(record)); // 7
    }

    /// Step 8: the record, `keyPtr` (stored kinds), the keyHash (single keys), the kind's list, the initial KEM record
    /// at version 0 (UA8-D4; owner 2026-10-31: `kemMax` stays 0) — the key, or its committed hash —, the registration
    /// blob (UA8-D7).
    function _record(
        bytes32 ua,
        uint16 kind,
        bytes memory d,
        bytes32 kh,
        IUARegistry.UAAttrs calldata attrs,
        bytes memory pop
    ) private {
        UAStore.Layout storage s = UAStore.layout();
        uint256 vl = UAStore.vkLength(kind);
        // `bls12381-multi` (spec 2026-11-19-bls12381-multi §2, owner ruling R2-Q1): the pointer holds `ua ‖ s` (48-byte limbs), the
        // blob no key bytes; `vl` (228) is its stored-kind flag, never a cut length
        bool multi = kind == UAKinds.BLS12381_MULTI;
        if (multi) vl = d.length;
        address ptr = vl == 0
            ? address(0)
            : SSTORE2.write(multi ? bytes.concat(ua, BlsMultiKeyData.compress(d)) : UAStore.cut(d, 0, vl));
        s.records[ua] = IUARegistry.Record(kind, uint40(block.timestamp), ptr, _list(kind, ua));
        if (kh != 0) s.keyOwner[kh] = ua; // msig: none
        if (attrs.kemPkHash != 0) s.kemCommit[ua] = UAStore.KemCommit(attrs.kemPkHash, attrs.kem.scheme);
        else if (attrs.kem.scheme != 0) s.kem[ua][0] = SSTORE2.writeChunks(UAKinds.kemPk(attrs.kem));
        s.reg[ua] = SSTORE2.writeChunks(abi.encode(UAStore.cut(d, vl, d.length - vl), pop));
    }

    /// Appends `ua` to its kind's list (every kind, msig included) and returns its index.
    function _list(uint16 kind, bytes32 ua) internal returns (uint40) {
        UAStore.Layout storage s = UAStore.layout();
        uint256 n = s.uaCount[kind];
        s.uaAt[kind][n] = ua;
        s.uaCount[kind] = n + 1;
        return uint40(n);
    }

    /// Step 1 (spec 2026-11-19-registry-verify-only-kinds §3): registrable here, else `UAVerifyOnly` for a kind carried verify-only (its
    /// home is `kindHome(kind)`), else `UAKindDisabled`; before any other check.
    function _step1(uint16 kind) internal pure {
        uint256 cfg = UARegistryCoreLib._cfgKind();
        if (UAStore._registrable(cfg)) return;
        if (cfg >> 224 & 1 != 0) revert IUARegistry.UAVerifyOnly(kind);
        revert IUARegistry.UAKindDisabled(kind);
    }

    /// Steps 1–4: kind enabled, key data canonical, the id (not native-space, not registered here or in gen 1), the
    /// keyHash (single keys) or the members (msig).
    function _identify(uint16 kind, bytes memory d) internal view returns (bytes32 ua, bytes32 kh) {
        _step1(kind); // 1
        bool structure = kind == UAKinds.MSIG;
        // 2. msig: the layout with the widest member set; the chain profile's MEMBER set is step 4 (UAMemberUnknown).
        UAKinds.validateKeyData(kind, d, structure || IUARegistry(address(this)).hederaNative());
        ua = UAKinds.uaOf(kind, d); // 3
        if (UAKinds.inNativeSpace(ua)) revert IUARegistry.UAIdInNativeSpace(ua);
        // P12 (spec 2026-11-19-registry-verify-only-kinds §11.1): a single-key kind and its keyHash group live in this generation only
        // (the constructor's line rule), so its id and key are looked up here; `msig` (every generation) walks the line
        if (structure ? UARegistryCoreLib._kindOf(ua) != 0 : UAStore.layout().records[ua].kind != 0) {
            revert IUARegistry.UAAlreadyRegistered(ua);
        }
        kh = _claim(kind, d, structure); // 4
    }

    /// Step 4: single-key kinds claim their keyHash (`UAKeyInUse`); structures check their members (no keyHash).
    function _claim(uint16 kind, bytes memory d, bool structure) internal view returns (bytes32 kh) {
        if (structure) {
            uint256 nc = _nativeCap();
            (uint256 w, bool vo) = _membersWorst(d, nc, false);
            (uint256 fb, uint256 ww) = _modes(d, 0, w, vo, nc);
            if (!_hard(d, fb, ww, _authBytes(d, 192), UARegistryCoreLib._pqEligible(d, false))) {
                revert IUARegistry.UAKeyData(UAKinds.MSIG); // owner P9
            }
            return 0;
        }
        kh = UAKinds.keyHashOf(kind, d);
        bytes32 owner = UAStore.layout().keyOwner[kh]; // P12: the group lives here only
        if (owner != 0) revert IUARegistry.UAKeyInUse(kh, owner);
    }

    /// Step 5 (UA-6 U3, UA-8 P2 / P7 / P8): the attributes, checked before the PoP in portable.json's order. Returns the
    /// `UAPortableRecord` struct hash (typed-signing TS-D1; the zero KEM record without one, TS-D2) and the PQZ keyHash `h` (group `pqz-mlwe`, 0 without a key). `UAPqzHolder` / `UAKemHolder` for
    /// a kind (or an `msig` that is not PQ-eligible) that may not hold the key, and `UAPqzHolder` for an `msig` PQZ holder
    /// whose worst-case authorization, with a gen-2 registry's forwarding hold, + `PqzSet.PQZ_DEBIT_MIN_GAS` exceeds
    /// the registry's `txGasCap`; `UAPqzPopHash` unless a PQZ key comes with a proof hash and only with it, and given proof bytes hash to it;
    /// `UAKeyData(0x0142)` for a PQZ key of no parameter set's length; the KEM key (version 0, owner 2026-10-31):
    /// `UAKemKeyLength` for an assembled key other than the scheme-1 length (1,601 B) — for the hash commit
    /// (`kemPkHash` ≠ 0), any key bytes next to the scheme —, `UAKemScheme` for a scheme id not enabled, `UAKemCheck` for
    /// a full key the public check refuses (CTR-UA-0079);
    /// `UAKindDisabled(0x0142)` for a PQZ key on a gen 2 whose gen 1 enables 0x0142 (ruling A5-I1). The PQZ key's owner
    /// (`UAKeyInUse`) is step 7, for a proven key.
    function _attrs(uint16 kind, bytes memory d, bytes32 ua, IUARegistry.UAAttrs calldata attrs, bytes calldata pqzPop)
        private
        view
        returns (bytes32 record, bytes32 h)
    {
        bool pqz = attrs.pqzKey.length != 0;
        bytes memory kemPk = UAKinds.kemPk(attrs.kem);
        bool commit = attrs.kemPkHash != 0;
        if (pqz) _pqzHolder(kind, d, ua, false);
        if ((commit || kemPk.length != 0) && !_kemHolder(kind)) revert IUARegistry.UAKemHolder(ua);
        if (pqz != (attrs.pqzPopHash != 0) || attrs.pqzPopHash == EMPTY_PROOF_HASH) {
            revert IUARegistry.UAPqzPopHash(ua);
        }
        if (pqzPop.length != 0 && keccak256(pqzPop) != attrs.pqzPopHash) revert IUARegistry.UAPqzPopHash(ua);
        if (pqz) h = _pqzKeyHash(attrs.pqzKey);
        bytes32 kh;
        if (commit) {
            if (attrs.kem.mlkemEk.length != 0 || attrs.kem.x25519 != 0) {
                revert IUARegistry.UAKemKeyLength(kemPk.length);
            }
            _checkKemScheme(attrs.kem.scheme);
            kh = UAKinds.kemRecordHash(ua, 0, attrs.kem.scheme, attrs.kemPkHash);
        } else {
            if (kemPk.length != 0) _checkKemPk(kemPk);
            kh = UAKinds.kemRecordHash(ua, 0, kemPk);
        }
        record = UAKinds.portableRecordHash(ua, kind, h, kh);
    }

    /// A PQZ key holder (UA-6 U3, UA8-D12): a KEM holder, or a PQ-eligible `msig`.
    function _holder(uint16 kind, bytes memory d) internal view returns (bool) {
        return _kemHolder(kind) || (kind == UAKinds.MSIG && UARegistryCoreLib._pqEligible(d, false));
    }

    /// A KEM key holder (CTR-UA-0032; owner 2026-11-05, confirmed 2026-11-07; plan T66a): `mldsa44`, `mldsa65`, `fndsa512`, `mldsa87`
    /// (CTR-UA-0039 Q2), `fndsa1024` (CTR-UA-0040 Q2). Never an `msig`, PQ-eligible or not: a sender seals to each accepted member's own key.
    function _kemHolder(uint16 kind) internal pure returns (bool) {
        return kind == UAKinds.MLDSA44 || kind == UAKinds.MLDSA65 || kind == UAKinds.FNDSA512 || kind == UAKinds.MLDSA87
            || kind == UAKinds.FNDSA1024;
    }

    /// May `ua` (`kind`, key data `d`) hold a PQZ key here (`register`, `setPqzKey`)? `UAKindDisabled(0x0142)` on a gen 2
    /// whose gen 1 enables 0x0142, `UAPqzHolder` for a non-holder or an `msig` over the debit bound. `gen1`: a record gen 1 holds
    /// (`setPqzKey` on a gen-2 host); gen 1 verifies its native slots with its own clone hash, so they count 400 k, as `_slotCap`
    /// counts a gen-1 inner's.
    function _pqzHolder(uint16 kind, bytes memory d, bytes32 ua, bool gen1) internal view {
        // ruling A5-I1 (3) (spec 2026-11-19-registry-verify-only-kinds §11.2): a generation without 0x0142 behind one that enables it
        // refuses a PQZ key for its own records (no home yet: a key placed here could never be proven on this chain)
        address g1 = UARegistryCoreLib._pred();
        if (
            !gen1 && uint160(UARegistryCoreLib._cfgPqz()) == 0 && g1 != address(0)
                && IUARegistry(g1).kindHome(UAKinds.PQZ_MLWE) != address(0)
        ) revert IUARegistry.UAKindDisabled(UAKinds.PQZ_MLWE);
        if (!_holder(kind, d)) revert IUARegistry.UAPqzHolder(ua);
        // MD-13 (owner 2026-11-15, F-1): every holder kind, a single key with its own cap (gen 1's for a record gen 1 holds)
        // owner M2: `w` the fallback worst of the consumer path (§4's consumer mode), for a record held elsewhere `_slotCap`'s
        if (kind != UAKinds.MSIG) {
            (uint256 w,,) =
                gen1 ? _slotCap(kind, ua, FALLBACK, 0, false) : (UAStore._capOf(UARegistryCoreLib._cfgKind()), 0, false);
            return _msigDebit(w, 192 + _slotBytes(kind, 0), ua);
        }
        // CTR-PQZ-0012 (review2 C0-5, controller proposal, owner may override): an `msig` holder's worst-case
        // authorization plus the set's cheapest PQZL debit (its full relayed transaction, fee signer included) must fit
        // one transaction at the registry's `txGasCap` (owner X1), else every credit to it could be locked. Not the chain's own limit.
        // UA8-D12: the PQZ key only, not the KEM record. The authorization's own calldata counts too, 16 gas a byte and the EIP-7976 floor of
        // 64: `PQZ_DEBIT_MIN_GAS` holds one holder signature, which is counted again here, on the safe side.
        // CTR-UA-0044 MM-14: a member that grew a level since is left out, never a revert (the key write still runs)
        (uint256 fb,) = _worstHeld(d, LENIENT | FALLBACK, gen1 ? UAStore.SMART_KEY_1271_GAS : _nativeCap());
        _msigDebit(fb, _authBytes(d, 192), ua);
    }

    /// The debit bound of `_pqzHolder`: `w` the holder's worst authorization (an `msig`: its `_membersWorst` over its enabled slots;
    /// a single key: its kind's cap), `a` its calldata bytes. A gen-2 registry in front forwards the whole authorization to the one
    /// that holds the record (`UAStore.via`) and holds 1/63 of it again plus the margin: counted here (a single key's verifier
    /// call holds the same, `UAStore.capped`). `UAPqzHolder`.
    function _msigDebit(uint256 w, uint256 a, bytes32 ua) internal view {
        if (!_debitFits(w, a, _txGasCap())) revert IUARegistry.UAPqzHolder(ua);
    }

    /// Line 1 adds `PQZ_DEBIT_RETENTION_GAS` (owner 2026-12-19, CTR-UA-0016's Change "debit-retention"): the measured gap
    /// between the one 1/63 hold counted here and the holder's check nested in the relayed debit's frames on a chain.
    function _debitFits(uint256 w, uint256 a, uint256 cap) internal pure returns (bool) {
        uint256 debit = PqzSet.PQZ_DEBIT_MIN_GAS;
        return w + w / 63 + SigCheck.GAS_MARGIN + debit + PqzSet.PQZ_DEBIT_RETENTION_GAS + 16 * a <= cap
            && debit + 64 * a <= cap;
    }

    /// M10 (d) (owner P16): the registry constructor's check of a verify-only kind's single-key fallback against `_msigDebit`'s
    /// bound, where `0x0142` is on the line: this generation's cap `vc` (its hold is the bound's 1/63), the walk over `hops`
    /// generations and `VO_READ_GAS`, the home's cap `hc` and one hand-off, the kind's largest signature, this generation's `cap`
    /// (`_slotCap`'s `FALLBACK` row for a record held elsewhere, read without the registry's code).
    function voDebitFits(uint16 kind, uint256 vc, uint256 hc, uint256 hops, uint256 cap) external pure returns (bool) {
        return _debitFits(
            vc + hops * LINE_HOP_GAS + VO_READ_GAS + hc + hc / 63 + SigCheck.GAS_MARGIN,
            192 + (_sigBytes(kind) + 31) / 32 * 32,
            cap
        );
    }

    /// The PQZ keyHash (group `pqz-mlwe`); `UAKeyData(0x0142)` for a key of no parameter set's length.
    function _pqzKeyHash(bytes memory pqzKey) internal pure returns (bytes32) {
        uint256 n = pqzKey.length; // PqzSet.PK of the four sets: 2,048 B per 256 of n, n 2,048 … 2,816
        if (n < 16_384 || n > 22_528 || n % 2_048 != 0) revert IUARegistry.UAKeyData(UAKinds.PQZ_MLWE);
        return UAKinds.keyHashOf(UAKinds.PQZ_MLWE, pqzKey);
    }

    /// Step 7, the PQZ key (UA8-D8) as version 0 (group 3g): the key (SSTORE2), its proof hash, the per-UA key marker; with
    /// `pqzPop`, the proof bytes, and where slot 0x0142 has a verifier `R_REG` over `uaMessage(0x0142, PURPOSE_POP_V2,
    /// portable)` (`portable` = typed `UAPortableRecord`) (it refuses a key of another set's length or with a coefficient
    /// `≥ q`; `UAPoP`), capped with the hold, then the proven key's owner (`UAKeyInUse`, either generation), `keyOwner(h)`,
    /// the `0x0142` list; `UAPqzKeyCurrent(ua, 0)` when eligible. No `UAPqzKeyAdded` (F-10: `UARegistered` carries it).
    function _pqzAttach(
        bytes32 ua,
        IUARegistry.UAAttrs calldata attrs,
        bytes calldata pqzPop,
        bytes32 h,
        bytes32 portable
    ) private {
        UAStore.Layout storage s = UAStore.layout();
        if (h == 0) return;
        s.pqzKey[ua][0].ptr = SSTORE2.write(attrs.pqzKey);
        s.pqzRotations.push(ua); // CTR-UA-0078: version 0 stored
        s.pqzPopHash[ua][0] = attrs.pqzPopHash;
        s.pqzKeyUsed[ua][h] = true;
        if (pqzPop.length == 0) return;
        _pqzProof(
            ua,
            0,
            attrs.pqzKey,
            pqzPop,
            h,
            UAKinds.uaMessage(UAKinds.PQZ_MLWE, UAKinds.PURPOSE_POP_V2, portable),
            pqzPop[0:0]
        );
    }

    /// Version `v`'s proof bytes stored; where slot 0x0142 has a verifier and it accepts `pqzPop` over `message`, proven
    /// (`_pqzOwn`). Eligible (KV-3): proven, or without the verifier this build's set length (C2, F-1: its bytes are stored
    /// here); an eligible version may become current (`_pqzCurrent`).
    function _pqzProof(
        bytes32 ua,
        uint64 v,
        bytes memory pqzKey,
        bytes calldata pqzPop,
        bytes32 h,
        bytes32 message,
        bytes calldata logged
    ) internal {
        UAStore.layout().pqzPop[ua][v] = SSTORE2.writeChunks(pqzPop);
        uint256 cfg = UARegistryCoreLib._cfgPqz();
        bool proven = uint160(cfg) != 0;
        if (proven) {
            bytes memory data = abi.encodeWithSelector(IUAPopVerifier.verifyPop.selector, pqzKey, message, pqzPop);
            if (!UAStore.capped(address(uint160(cfg)), UAStore._capOf(cfg), data, 1, true)) revert IUARegistry.UAPoP();
            _pqzOwn(ua, v, h);
        }
        emit IUARegistry.UAPqzPopStored(ua, v, UAStore.checked(proven), logged);
        if (proven || pqzKey.length == PqzSet.PK) _pqzCurrent(ua, v);
    }

    /// A proven version: its owner (`UAKeyInUse` for a hash any UA owns, this one included: KV-2), `keyOwner`, the `0x0142`
    /// list once per UA (decoys are drawn per UA, never per version), `proven`.
    function _pqzOwn(bytes32 ua, uint64 v, bytes32 h) internal {
        UAStore.Layout storage s = UAStore.layout();
        bytes32 owner = UARegistryCoreLib._keyOwner(h);
        if (owner != 0) revert IUARegistry.UAKeyInUse(h, owner);
        s.keyOwner[h] = ua;
        UAStore.PqzVersions storage vs = s.pqzVersions[ua];
        if (!vs.listed) {
            _list(UAKinds.PQZ_MLWE, ua);
            vs.listed = true;
        }
        s.pqzKey[ua][v].proven = true;
    }

    /// An eligible version at or above `current` becomes current (KV-3: `current` never goes down; equal only for version
    /// 0, whose proof is stored once), `UAPqzKeyCurrent`.
    function _pqzCurrent(bytes32 ua, uint64 v) internal {
        UAStore.PqzVersions storage vs = UAStore.layout().pqzVersions[ua];
        if (v < vs.current) return;
        vs.current = v;
        UAStore.layout().pqzRotations.push(ua); // CTR-UA-0078: on equality too (version 0's proof), `listed` or not
        emit IUARegistry.UAPqzKeyCurrent(ua, v);
    }

    function pqzHolder(uint16 kind, bytes memory d, bytes32 ua, bool gen1) external {
        _pqzHolder(kind, d, ua, gen1);
    }

    /// `updateMsig` rows 11–13 (CTR-UA-0044) on the target `t` (blob form) of `ua`, `stored` its structure before: the registration
    /// bound over the enabled slots, a member that grew a level since left out (`UAKeyData(0x0120)`, MM-14); the PQZ holder rule
    /// (Q4: a PQ-eligible target passes the debit bound, else the stored one may not have been PQ-eligible; `UAPqzHolder`); the
    /// next update fits one transaction (`UAMsigSlots`): its authorization `w` plus the largest quorum's signature calldata `a` at
    /// 16 gas a byte, or the EIP-7976 floor of 64 a byte over those signatures when it is larger, plus the measured constants (Fable
    /// P2-1: the signatures' calldata, as `_msigDebit` counts it; a member's 96 B at the floor, 6,144, is within the 6,129 of regular
    /// gas measured a slot and the rounding of `MSIG_UPDATE_SLOT_GAS`).
    function msigBound(bytes32 ua, bytes memory t, bytes memory stored) external {
        uint256 nc = _nativeCap();
        (uint256 w, bool vo) = _membersWorst(t, nc, true);
        (uint256 fb, uint256 ww) = _modes(t, LENIENT, w, vo, nc);
        bool pq = UARegistryCoreLib._pqEligible(t, false);
        uint256 a = _authBytes(t, 192);
        if (pq) _msigDebit(fb, a, ua);
        else if (UARegistryCoreLib._pqEligible(stored, false)) revert IUARegistry.UAPqzHolder(ua);
        if (!_hard(t, fb, ww, a, pq)) revert IUARegistry.UAMsigSlots(UAStore.u16(t, 2)); // owner P9
    }

    /// Spec 2026-11-19-registry-verify-only-kinds §4 (owner P9, X1, M10 a – c): the structure `d` fits one transaction of `txGasCap` in either mode, their **maximum**, never their sum. Consumer
    /// mode: the fallback worst, the intrinsic 21,000 and `UA_CONSUMER_RESERVE_GAS`. Write mode: each member at its holder's path,
    /// plus the dearest write that fixes or uses the structure: registration (`MSIG_REGISTER_GAS`), `updateMsig`
    /// (`MSIG_UPDATE_GAS`, `MSIG_UPDATE_SLOT_GAS` a slot, `MSIG_UPDATE_INNER_GAS` an enabled `msig` slot: row 13) and, PQ-eligible,
    /// `setPqzKey` (`PQZ_KEY_WRITE_GAS`); `acceptMembership` checks one slot (M10 c). Each with the signatures' calldata `a` at
    /// 16 gas a byte, or the EIP-7976 floor of 64 when larger. `fb` / `ww` the fallback and write worsts of `d` (`_modes`), `a`
    /// its signatures' bytes, `pq` PQ-eligible: the caller's, read once.
    function _hard(bytes memory d, uint256 fb, uint256 ww, uint256 a, bool pq) internal view returns (bool) {
        uint256 n = UAStore.u16(d, 2);
        uint256 en = UAStore.enabledOf(d);
        uint256 wr = MSIG_UPDATE_GAS + n * MSIG_UPDATE_SLOT_GAS;
        for (uint256 i; i < n; ++i) {
            if (en >> i & 1 != 0 && UAStore.u16(d, 4 + 36 * i) == UAKinds.MSIG) wr += MSIG_UPDATE_INNER_GAS;
        }
        if (wr < MSIG_REGISTER_GAS) wr = MSIG_REGISTER_GAS;
        if (pq && wr < PQZ_KEY_WRITE_GAS) wr = PQZ_KEY_WRITE_GAS;
        uint256 c = _calldata(fb, a) + 21_000 + UA_CONSUMER_RESERVE_GAS;
        wr += _calldata(ww, a);
        return (c > wr ? c : wr) <= _txGasCap();
    }

    /// `w` with the signatures' `a` calldata bytes: 16 gas a byte, or the EIP-7976 floor of 64 a byte when that is larger.
    function _calldata(uint256 w, uint256 a) internal pure returns (uint256) {
        return w + 16 * a > 64 * a ? w + 16 * a : 64 * a;
    }

    /// The registry's per-transaction gas cap (owner X1): its immutable, called back on `address(this)` like `verifyBudget`.
    function _txGasCap() internal view returns (uint256) {
        return IUARegistry(address(this)).txGasCap();
    }

    /// `_pqzProof` with the proof bytes logged (`storePqzPop`).
    function pqzProof(bytes32 ua, uint64 v, bytes memory pqzKey, bytes calldata pqzPop, bytes32 h, bytes32 message)
        external
    {
        _pqzProof(ua, v, pqzKey, pqzPop, h, message, pqzPop);
    }

    /// `kind`'s validated key data (`UAKinds.validateKeyData`, not Hedera-native) and its id (`cacheExpandedKey`).
    function keyUa(uint16 kind, bytes memory keyData) external returns (bytes32) {
        UAKinds.validateKeyData(kind, keyData, false);
        return UAKinds.uaOf(kind, keyData);
    }

    /// Empty -> `UAKemKeyLength`; scheme id (first byte) not enabled -> `UAKemScheme`; other length -> `UAKemKeyLength`; a key that
    /// fails the public admission check -> `UAKemCheck` (CTR-UA-0079).
    function _checkKemPk(bytes memory pk) internal pure {
        if (pk.length == 0) revert IUARegistry.UAKemKeyLength(0);
        _checkKemScheme(uint8(pk[0]));
        if (pk.length != UAKinds.KEM_PK_LENGTH) revert IUARegistry.UAKemKeyLength(pk.length);
        if (!UAKinds.kemAdmissible(pk)) revert IUARegistry.UAKemCheck();
    }

    function _checkKemScheme(uint8 scheme) internal pure {
        if (scheme != UAKinds.KEM_SCHEME_MLKEM1024_X25519) revert IUARegistry.UAKemScheme(scheme);
    }

    /// CTR-UA-0023 (owner 2026-11-15): on a refused check of `ua` (`kind`, its verifier `cfg`), the named refusal where the cause is an
    /// incomplete ML-DSA cache on a verifier without a precompile (there only the complete cache verifies: the FIPS-key verify of
    /// ML-DSA-65 / -87 is over EIP-7825's 2^24 and dearer than every cached cap): `UAKeyNotCached`, `cacheExpandedKey` every part
    /// first. Asked only after a false verdict, so an accepted check pays nothing for it.
    function _notCached(uint256 cfg, uint16 kind, bytes32 ua) internal view {
        if (
            PqUA.mldsaParts(kind) != 0 && UAStore._registrable(cfg) && UAStore.expanded(ua, kind).length == 0
                && UAStore.noPrecompile(address(uint160(cfg)))
        ) revert IUARegistry.UAKeyNotCached(ua);
    }

    // ----- the msig bound -----

    /// Step 4 for `msig`: every member ∈ MEMBER of this chain profile and native or registered under its stated kind; the
    /// worst case of a minimal authorizing set (the `c` largest caps + `c` × `MSIG_MEMBER_GAS` + `MSIG_ACCEPTED_GAS`, + the caller's
    /// hold for the largest single cap, at either level, beyond the 400 k that `MSIG_MEMBER_GAS` covers) fits `verifyBudget`;
    /// `nativeCap` what one native slot of `d` may spend in the generation that verifies it. CTR-UA-0044: the enabled slots only;
    /// `lenient` (MM-14): a member's own `msig` slots are left out, else `UAMemberUnknown`.
    function _membersWorst(bytes memory d, uint256 nativeCap, bool lenient)
        internal
        view
        returns (uint256 worst, bool vo)
    {
        (worst, vo) = _worstHeld(d, lenient ? LENIENT : 0, nativeCap);
        if (worst > IUARegistry(address(this)).verifyBudget()) revert IUARegistry.UAKeyData(UAKinds.MSIG);
    }

    /// `_worst` of `d` in `mode` with the caller's hold for its largest held cap beyond the 400 k `MSIG_MEMBER_GAS` covers.
    function _worstHeld(bytes memory d, uint256 mode, uint256 nativeCap)
        internal
        view
        returns (uint256 worst, bool vo)
    {
        uint256 held;
        (worst, held, vo) = _worst(d, mode, nativeCap, IUARegistry(address(this)).hederaNative());
        if (held > UAStore.SMART_KEY_1271_GAS) worst += (held - UAStore.SMART_KEY_1271_GAS) / 63;
    }

    /// The fallback and write worsts of `d` (§4 P9), each `w` (`d`'s consumer worst in `mode`) unless a verify-only member held
    /// elsewhere is in it (`vo`): the one slot the modes change, so the walks run again only then.
    function _modes(bytes memory d, uint256 mode, uint256 w, bool vo, uint256 nc)
        internal
        view
        returns (uint256 fb, uint256 ww)
    {
        if (!vo) return (w, w);
        (fb,) = _worstHeld(d, mode | FALLBACK, nc);
        (ww,) = _worstHeld(d, mode | WRITE, nc);
    }

    /// One level of the bound: the worst of `d` without the caller's hold, and the largest single cap in it (`held`). An `msig` member
    /// counts its own worst as its cap, so the total is every signature across both levels, plain members and inner thresholds
    /// together; `mode & INNER`: this is that member, and it may hold no `msig` (`UAMemberUnknown`: two levels only), unless
    /// `LENIENT`, which leaves such a slot out (MM-14). Only the slots that can sign count (`_signs`), packed to the front.
    function _worst(bytes memory d, uint256 mode, uint256 nativeCap, bool hedera)
        internal
        view
        returns (uint256 worst, uint256 held, bool vo)
    {
        uint256 count = UAStore.u16(d, 2);
        uint256[] memory weights = new uint256[](count);
        uint256[] memory caps = new uint256[](count);
        uint256[2] memory hv; // the largest held cap; 1 when a verify-only member held elsewhere is in it
        uint256 k;
        for (uint256 i; i < count; ++i) {
            if (!_signs(d, i, mode)) continue;
            caps[k] = _slotInto(d, i, mode, nativeCap, hedera, hv);
            weights[k++] = UAStore.u16(d, 38 + 36 * i);
        }
        assembly ("memory-safe") {
            mstore(caps, k)
            mstore(weights, k)
        }
        (held, vo) = (hv[0], hv[1] != 0);
        _sort(caps);
        uint256 c = _quorum(weights, UAStore.u16(d, 0));
        worst = c * MSIG_MEMBER_GAS + MSIG_ACCEPTED_GAS;
        for (uint256 i; i < c; ++i) {
            worst += caps[k - 1 - i];
        }
    }

    /// `_slotCap` of slot `i` of `d`, its held cap and verify-only flag folded into `hv`.
    function _slotInto(bytes memory d, uint256 i, uint256 mode, uint256 nativeCap, bool hedera, uint256[2] memory hv)
        private
        view
        returns (uint256 cap)
    {
        (uint256 h, bool v) = (0, false);
        (cap, h, v) =
            _slotCap(uint16(UAStore.u16(d, 4 + 36 * i)), bytes32(UAStore.word(d, 6 + 36 * i)), mode, nativeCap, hedera);
        if (h > hv[0]) hv[0] = h;
        if (v) hv[1] = 1;
    }

    /// Can slot `i` of `d` sign at this level (CTR-UA-0044): enabled (MM-9), and not a member's own `msig` slot under `LENIENT`
    /// (MM-14: verification gives it no list, `UAStore.lift`).
    function _signs(bytes memory d, uint256 i, uint256 mode) internal pure returns (bool) {
        return UAStore.enabledOf(d) >> i & 1 != 0
            && (mode & (INNER | LENIENT) != INNER | LENIENT || UAStore.u16(d, 4 + 36 * i) != UAKinds.MSIG);
    }

    /// How many of the lightest slots reach `threshold`: no quorum has more (a minimal one, or one that stops at the threshold).
    /// All of them when they cannot (a member's structure without its own `msig` slots, MM-14).
    function _quorum(uint256[] memory weights, uint256 threshold) internal pure returns (uint256 c) {
        _sort(weights);
        for (uint256 acc; acc < threshold && c < weights.length; ++c) {
            acc += weights[c];
        }
    }

    /// The bytes of the largest `MemberSig[]` a quorum of `d` signs (spec 2026-11-02-msig-nested §2): a signing slot `head + ⌈sig / 32⌉ × 32`,
    /// `head` 192, 128 for a leaf of an inner list; an `msig` slot 192 and its own largest list. CTR-UA-0044: the slots that can sign
    /// (`_signs`; an inner list's own `msig` slots never, MM-14). Not counted (R-6 of the Fable fix check, 2026-11-26): the
    /// signing `msig`'s own version tag in `UASig.signature` (CTR-UA-0074: one 32-byte word at version >= 1; `updateMsig` and a
    /// registration's `pop` carry none), at most 32 x 64 = 2,048 gas at the EIP-7976 floor, below each margin it meets: the
    /// consumer reserve 350,000 against 310,144 measured (+39,856), the `setPqzKey` row 2,620,000 counts the
    /// tag by name (its signatures' bytes counted again by `_calldata`), the debit bound one holder signature counted twice (`_pqzHolder`).
    function _authBytes(bytes memory d, uint256 head) internal view returns (uint256 n) {
        uint256 count = UAStore.u16(d, 2);
        uint256[] memory weights = new uint256[](count);
        uint256[] memory sizes = new uint256[](count);
        uint256 k;
        for (uint256 i; i < count; ++i) {
            if (!_signs(d, i, head == 128 ? INNER | LENIENT : 0)) continue;
            uint256 o = 4 + 36 * i;
            weights[k] = UAStore.u16(d, o + 34);
            sizes[k++] = head + _slotBytes(uint16(UAStore.u16(d, o)), bytes32(UAStore.word(d, o + 2)));
        }
        assembly ("memory-safe") {
            mstore(sizes, k)
            mstore(weights, k)
        }
        _sort(sizes);
        uint256 c = _quorum(weights, UAStore.u16(d, 0));
        for (uint256 i; i < c; ++i) {
            n += sizes[k - 1 - i];
        }
    }

    function _slotBytes(uint16 kind, bytes32 id) internal view returns (uint256) {
        // CTR-UA-0074: 32 for an `msig` slot's version tag
        return kind == UAKinds.MSIG
            ? 32 + _authBytes(UARegistryCoreLib._msigBytes(id), 128)
            : (_sigBytes(kind) + 31) / 32 * 32;
    }

    /// A signature's bytes. ponytail: one figure for every classical kind and native member, 1,024 B over a WebAuthn assertion and over a wallet's usual
    /// ERC-1271 bytes; a wallet with a longer signature is its own limit, per-kind sizes if a holder ever sits near the edge on classical slots.
    function _sigBytes(uint16 kind) internal pure returns (uint256) {
        if (kind == UAKinds.MLDSA44) return 2_420;
        if (kind == UAKinds.MLDSA65) return 3_309;
        if (kind == UAKinds.FNDSA512) return 666;
        if (kind == UAKinds.SLHDSA128S) return 7_856;
        if (kind == UAKinds.MLDSA87) return 4_627;
        if (kind == UAKinds.FNDSA1024) return 1_280;
        return 1_024;
    }

    /// What one slot may spend (`cap`) and the largest single cap in it (`held`): a native member's, a registered kind's, or an `msig`
    /// member's own worst. A record gen 1 holds is one more call level: `cap / 63 + GAS_MARGIN`, as a member of a kind gen 1 alone
    /// enables; gen 1's natives may be clones of its own, so they count 400 k there.
    /// `vo`: a verify-only member held elsewhere is in it, the one slot whose figure the hard bound's modes change (§4 P9).
    function _slotCap(uint16 kind, bytes32 id, uint256 mode, uint256 nativeCap, bool hedera)
        private
        view
        returns (uint256 cap, uint256 held, bool vo)
    {
        IUARegistry self = IUARegistry(address(this));
        if (!UAKinds.isMember(kind, hedera)) revert IUARegistry.UAMemberUnknown(id);
        if (UAKinds.isNative(kind)) return (nativeCap, nativeCap, false);
        if (self.kindOf(id) != kind) revert IUARegistry.UAMemberUnknown(id);
        if (kind == UAKinds.MSIG) {
            if (mode & INNER != 0) revert IUARegistry.UAMemberUnknown(id);
            bool here = UAStore.layout().records[id].kind != 0;
            // an inner `msig` held elsewhere is forwarded whole to its holder (R6), so its members never meet this generation's
            // verify-only verifier: they count on the holder's path (`WRITE`), in every mode (Task 21 review P2-1)
            (cap, held, vo) = _worst(
                UARegistryCoreLib._msigBytes(id),
                here ? mode | INNER : mode | INNER | WRITE,
                here ? nativeCap : UAStore.SMART_KEY_1271_GAS,
                hedera
            );
            if (!here) (cap, vo) = (cap + cap / 63 + SigCheck.GAS_MARGIN + _walk(self, id), false); // forwarded whole (R6, N3)
            return (cap, held, vo);
        }
        cap = self.verifyCap(kind); // 0: this generation does not carry the kind (a carried cap is ≠ 0, verify-only included)
        // a surplus-form kind (`bls12381-multi`) this generation does not verify: its stored paths are `false` here (no
        // hand-off), so the slot could never accept or sign; refused at registration and update (Fable build review B1)
        if (cap == 0 && UAKinds.hasSurplusForm(kind)) revert IUARegistry.UAMemberUnknown(id);
        address h = UARegistryCoreLib._holder(id);
        if (h != address(0)) {
            // spec 2026-11-19-registry-verify-only-kinds §4 (P3, N3): a member held elsewhere costs its walk (`LINE_HOP_GAS` a
            // generation between here and its holder); verify-only here, this generation's cap and the reads of its record
            // (`VO_READ_GAS`); not carried here, the holder's cap and one hand-off (the holder holds cap / 63 + GAS_MARGIN again
            // inside the 63/64 this generation gives it), never `predecessor`'s cap
            // (§4 P9: `WRITE` the holder's path only, W1; `FALLBACK` this generation's cap, its reads and the holder's path)
            uint256 reads = _walk(self, id);
            uint256 hc = IUARegistry(h).verifyCap(kind);
            hc += hc / 63 + SigCheck.GAS_MARGIN;
            if (cap == 0) return (hc + reads, hc + reads, false);
            if (mode & WRITE != 0) return (hc + reads, hc + reads, true);
            return (cap + reads + VO_READ_GAS + (mode & FALLBACK != 0 ? hc : 0), cap, true);
        }
        return (cap, cap, false);
    }

    /// The walk to the holder of `id`, held elsewhere (§4, P3): `LINE_HOP_GAS` a generation between this one and the holder.
    function _walk(IUARegistry self, bytes32 id) private view returns (uint256) {
        return (self.generation() - IUARegistry(UARegistryCoreLib._holder(id)).generation()) * LINE_HOP_GAS;
    }

    /// A native member may be (or later become, counterfactually) a `SmartKeyAccount` clone: the bound takes its cap.
    function _nativeCap() internal view returns (uint256) {
        return UARegistryCoreLib._cloneHash() != 0 ? UAStore.SMART_KEY_1271_GAS : SigCheck.ERC1271_GAS;
    }

    /// Insertion sort, ascending (count ≤ 16: the slots that can sign, CTR-UA-0044 at most 16 enabled).
    function _sort(uint256[] memory a) internal pure {
        for (uint256 i = 1; i < a.length; ++i) {
            uint256 v = a[i];
            uint256 j = i;
            for (; j > 0 && a[j - 1] > v; --j) {
                a[j] = a[j - 1];
            }
            a[j] = v;
        }
    }

    // ----- the core's portable check (owner 2026-11-19) -----

    /// Step 6's PoP by the core's `portableOk` over `UASig("", sig, members)`: the same `_sigOk` as before the split, on this
    /// frame's appended words.
    function _popOk(
        uint16 kind,
        bytes memory d,
        bytes32 ua,
        bytes32 rd,
        bytes memory sig,
        IUARegistry.MemberSig[] memory members
    ) private returns (bool) {
        IUARegistry.UASig memory s = IUARegistry.UASig("", sig, members);
        return abi.decode(
            _lib(
                abi.encodeWithSelector(
                    UARegistryCoreLib.portableOk.selector, kind, d, ua, UAKinds.PURPOSE_POP_V2, rd, s
                )
            ),
            (bool)
        );
    }

    /// Runs a `UARegistryCoreLib` helper by a nested DELEGATECALL: `call`, then the four words the registry appended to this
    /// entry's calldata (its last 128 bytes), so the helper reads this frame's configuration; `address(this)` and the storage
    /// stay the registry's. One level only: the core never calls back here. A core without code reverts `UAConfig(0)` (a
    /// DELEGATECALL to it would succeed with nothing checked); the helper's revert data passes verbatim.
    function _lib(bytes memory call) private returns (bytes memory ret) {
        address core = address(UARegistryCoreLib);
        if (core.code.length == 0) revert UAConfig(0);
        bool ok;
        (ok, ret) = core.delegatecall(bytes.concat(call, msg.data[msg.data.length - 128:]));
        if (!ok) {
            assembly ("memory-safe") {
                revert(add(ret, 32), mload(ret))
            }
        }
    }
}
