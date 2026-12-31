// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {console2, Vm} from "forge-std/Test.sol";
import {MetaTxLib} from "../../../src/common/MetaTxLib.sol";
import {UAKinds} from "../../../src/ua/UAKinds.sol";
import {UARegistry} from "../../../src/ua/UARegistry.sol";
import {IUARegistry} from "../../../src/ua/IUARegistry.sol";
import {PqzCore} from "../../../src/pqz/PqzCore.sol";
import {PqzCt} from "../../../src/pqz/PqzCt.sol";
import {PqzSet} from "../../../src/pqz/PqzSet.sol";
import {IPqzSecondAuditor} from "../../../src/pqz/IPqzSecondAuditor.sol";
import {IPqzToken} from "../../../src/pqz/IPqzToken.sol";
import {NormalPqzToken} from "../../../src/pqz/NormalPqzToken.sol";
import {IPqzPool} from "../../../src/pqz/pool/IPqzPool.sol";
import {
    PqzPoolDelivery,
    PqzPoolDigest,
    PqzPoolLink,
    PqzPoolLinkOpen,
    PqzPoolNoteIn,
    PqzPoolOutput,
    PqzPoolRagequit,
    PqzPoolWithdraw,
    PqzPoolWithdrawStepA,
    PqzPoolWithdrawStepB
} from "../../../src/pqz/pool/PqzPoolTypes.sol";
import {POOL_SINK} from "../../../src/pqz/pool/PqzPoolTypes.sol";
import {WrappedPqzToken} from "../../../src/pqz/WrappedPqzToken.sol";
import {IFactoryToken} from "../../../src/factory/IFactoryToken.sol";
import {IOpenFactory} from "../../../src/factory/IOpenFactory.sol";
import {Catalogue, regArgs, withModules} from "../../helpers/Catalogue.sol";
import {GovernanceBits} from "../../../src/governance/GovernanceBits.sol";
import {IRegulatedToken} from "../../../src/regulated/IRegulatedToken.sol";
import {EnvKit} from "../../helpers/EnvKit.sol";
import {nid} from "../../helpers/Ids.sol";
import {MtxDigest} from "../../helpers/MtxDigest.sol";
import {PQZ_UID} from "../helpers/PqzRegistryBase.sol";
import {GasBurner, GasMeter, RegistryKindBurner, kindRows} from "../PqzStateGas.t.sol";
import {PqzPoolGasBase} from "./PqzPoolGas.t.sol";

/// @notice The measurement of `REST` and `REST_FLOOR` (CTR-PQZ-0028's Change of 2026-12-16 (2), R1, controller calls T24c-1
///         and T24c-2) over the pool's verdict-carrying entries at the set of the build, each in its dearest variant and
///         state: an `OFFCHAIN` opening token with the link and the auditor, `CREATOR` (a pass delivery on step A and the
///         public withdraw), of kind 4 and of kind 12 under `CHAIN_DERIVED`; the payouts of step B and the hidden ragequit
///         with both openings; the note tree (and the association tree) at index `2^31 − 1` (the last level's first use) and
///         at `2^32 − 1`, the dearer kept; each ring of 30 roots full, the accepted root its last; step 1 relayed
///         (`executeMetaTransaction`, an ECDSA envelope signer, fee 7), every other entry a direct call; every payee a
///         distinct derived UA, registered and cold (R1-1: `kindOf`, the UA ledger); a third case, kind 12 without the link,
///         pays and checks both payees in the entry; on kind 12 the deny list and `KYC` on, each party attested by a
///         provider, the fee recipient's freeze and the pause live in the record while their issuer bits have no holder
///         (neither counts, both read it); steps A and B with the payer's second auditor and a reference (SAU-0030), step B with
///         three openings; the calldata of the two withdraws and every proof without a zero byte the
///         encoding does not force (`_dense`); no mock left: the
///         registry the real one, a native EOA verifier, the holder's ML-DSA-65 at 151,718. Outside it, two stated limits
///         of the contract spec's §10: the hidden ragequit with both openings at `n2560-kmax16384` (over 2^24 with any
///         verifier; the table `ragequit-n2560`), and step 2 under `poolAssocStep() = 2` (a chain without the ML-DSA
///         precompile), logged by `test_offchainRest_assocStep2_statedLimit`. UNAUDITED.
contract PqzPoolRestTest is PqzPoolGasBase {
    uint256 internal constant RKEY = 0xA11CE;
    uint256 internal constant A_TREE = 136; // Layout.assoc: counters, frontier, ring (65 + 2j)

    /// the smallest signature the bound counts (a native id's, CTR-UA-0016: 192 + 1,024)
    uint256 internal constant EOA_SIG = 1_216;

    uint8 internal constant STEP1 = 0;
    uint8 internal constant STEP2 = 1;
    uint8 internal constant WITHDRAW = 2;
    uint8 internal constant STEPA = 3;
    uint8 internal constant STEPB = 4;
    uint8 internal constant LINK = 5;
    uint8 internal constant RAGEQUIT_PUB = 6;
    uint8 internal constant RAGEQUIT_HID = 7;
    uint8 internal constant STEPA_C = 8;
    uint8 internal constant STEPB_C = 9;
    bytes32 internal constant PAY_ID = keccak256("the reference");

    /// One token and one case of each entry on it, landed up to the entry.
    struct Case {
        address t;
        PqzPoolNoteIn n2;
        PqzPoolWithdraw w9;
        PqzPoolWithdrawStepA a9;
        PqzPoolWithdrawStepB b11;
        PqzPoolOutput o11;
        PqzPoolLinkOpen lo;
        PqzPoolLink lk;
        PqzPoolRagequit rp;
        PqzPoolRagequit rh;
        PqzPoolOutput oh;
        PqzPoolWithdrawStepA a9c;
        PqzPoolWithdrawStepB b20;
        PqzPoolOutput o20;
        IPqzSecondAuditor.PqzPoolWithdrawStepBSecondAuditorArgs c20;
    }

    Case[4] internal cs;
    uint256 internal k; // the case in use, its token `L`
    address internal L;
    /// controller call T24c-3's rows: the verdict's signature bytes (0: the native one)
    uint256 internal kindSig;
    bytes32 internal ver; // an `msig` verifier (`_slotted`) and its slots; 0: the native one
    uint256 internal slots;

    function _offVerifier() internal view override returns (bytes32) {
        return ver == 0 ? super._offVerifier() : ver;
    }
    uint256 internal maxStd;
    /// the pinned figure of the release build's via-IR faces (`test/vectors/pqz-pool-gas/<set>.json`), and where they are
    string internal constant FACES = "pqz_pool_release_rest_standard";
    /// and the forge build's own, pinned beside it: the larger of the two hides no change of the other
    string internal constant FORGE = "pqz_pool_forge_rest_standard";
    string internal faces_;
    uint8 internal released;
    /// the release build's libraries deployed by `_relLib`, by `<source>:<Name>`, and those the face being released
    /// links (recursively)
    mapping(string => address) internal relLib;
    address[] internal faceLibs;
    uint256 internal maxFloor;
    /// the regulated namespace (`RegulatedLib`) and the governance one (`GovernanceLib`)
    uint256 internal constant R_REG = 0xb2c09f76d73c73fd19cb676c5bc2ea2b05d0674d12ed1b6dc6508457a3913d00;
    uint256 internal constant R_GOV = 0x0a3a361961b35589cdb03530b6f9e23a4db6ca9a0dad5ddf5d7761c7fabc8700;
    uint256 internal constant S_CONFIG_MAX_FEE = 329; // Layout.config.maxFee
    /// the widest fee or amount without a zero byte below `maxShielded` (2^60), three of them below 2^64
    uint64 internal constant WIDE = 0x0101010101010101;

    /// Kind 12 with `KYC` on (the canonical registry); the deny list beside it, `_regulate`.
    function _denylist() internal pure override returns (bool) {
        return true;
    }

    // ------------------------------------------------------------------ the fixture

    function _openingOf(uint256 seed) internal pure returns (IPqzToken.PqzOpening memory o) {
        (o.mlkemCt, o.x25519Eph, o.sealedSeed) =
        (_blob(seed, PqzCore.MLKEM_CT), keccak256(abi.encode("eph", seed)), _blob(seed + 1, PqzCore.SEALED_SEED));
    }

    function _opened(uint256 seed) internal pure returns (PqzPoolOutput memory o, bytes32 h) {
        o = _outH(seed, true).o;
        (o.openingTo, o.openingAuditor) = (_openingOf(seed + 10), _openingOf(seed + 20));
        h = keccak256(abi.encode(o.openingTo, o.openingAuditor));
    }

    /// Step 1's arguments on the opening token: `uFrom` and the auditor's opening (the sink takes none, PQP-0020); the
    /// beneficiary a derived UA.
    function _args1(uint256 seed) internal view returns (IPqzToken.PqzTransferArgs memory a) {
        a = _args(L, POOL_SINK, more[6], 0, seed, true);
        (a.uFrom, a.openingAuditor) = (_blob(seed + 30, PqzCt.PK), _openingOf(seed + 31));
    }

    function _aspOf() internal view returns (PqzPoolDigest memory r) {
        if (IPqzPool(L).poolAssocStep() == 0) return r;
        uint256 j = ((_pw(L, A_TREE) >> 128) - 1) % 30;
        (r.w0, r.w1) = (_pw(L, A_TREE + 65 + 2 * j), _pw(L, A_TREE + 66 + 2 * j));
    }

    function _wl(uint256 s, bool pass) internal view returns (PqzPoolWithdraw memory w) {
        w = _wl(L, s);
        w.aspRoot = _aspOf();
        if (pass) (w.vMemo, w.delivery) = (PqzPoolDigest(uint256(5) << 192 | uint256(6) << 128, 0), _dFull(s + 6));
    }

    function _al(uint256 s, bool pass) internal view returns (PqzPoolWithdrawStepA memory a) {
        a = _al(L, s);
        a.aspRoot = _aspOf();
        if (pass) (a.vMemo, a.delivery) = (PqzPoolDigest(uint256(5) << 192 | uint256(6) << 128, 0), _dFull(s + 6));
    }

    /// Case `i`: the opening token of `v` and its entries, landed up to each through the mocked registry (`_unmock` after
    /// the last case).
    function _fixture(uint256 i, V memory v) internal {
        uint256 free; // the case is storage: its memory given back at its end, or the cases' memory gas ends the test
        assembly { free := mload(0x40) }
        vOpening = true;
        (k, L) = (i, _make(v));
        vOpening = false;
        Case storage x = cs[i];
        x.t = L;
        (uint64 d0, uint32 i0) = (_depositCount(L), uint32(IPqzPool(L).poolNextIndex()));
        _landPub(L, _pub(L, D1, 0, 3001));
        _landPub(L, _pub(L, D1, 0, 3002));
        x.n2 = _n(L, _depositCount(L), _c(3040));
        _land(L, _args1(3003), _c(3003), _dEmpty());
        _public(NormalPqzToken(L), address(this), SCALE << 58); // what the widest fees of `_dense` are paid from
        NormalPqzToken(L).mtxShield(alice, 1 << 58);
        _landPayouts(x, v.l);
        x.rp = _rq(L, d0, i0, 1, 3170);
        x.rh = _rq(L, d0, i0, 2, 3180);
        (x.oh, x.rh.openingsHash) = _opened(3190);
        _fullRing(S_RING - 65);
        if (IPqzPool(L).poolAssocStep() != 0) _fullRing(A_TREE);
        (x.w9, x.a9) = (_dense(_wOf(3210, v.l, v.c), v.l), _dense(_aOf(3220, v.l, v.c), v.l));
        x.a9c = x.a9;
        if (v.kind == 12 || v.kind == 13) _regulate();
        assembly { mstore(0x40, free) }
    }

    function _wOf(uint256 s, bool link, bool pass) internal view returns (PqzPoolWithdraw memory w) {
        w = _wl(s, pass);
        (w.recipient, w.feeRecipient) = (more[2], more[3]);
        if (!link) (w.linkCommit, w.feeL) = (PqzPoolDigest(0, 0), 0);
    }

    function _aOf(uint256 s, bool link, bool pass) internal view returns (PqzPoolWithdrawStepA memory a) {
        a = _al(s, pass);
        a.feeRecipient = more[3];
        if (!link) (a.linkCommit, a.feeL) = (PqzPoolDigest(0, 0), 0);
    }

    /// A withdraw and a step A landed (with the link, the step A's landed too), step B and the link ready on them.
    function _landPayouts(Case storage x, bool link) internal {
        PqzPoolWithdraw memory w = _wOf(3110, link, false);
        _withdraw(L, w);
        PqzPoolWithdrawStepA memory a = _aOf(3120, link, false);
        _stepA(L, a);
        PqzPoolLink memory l = _lk(3130).k;
        if (link) _link(L, _lo(L, a.nullifier, l), l);
        _public(NormalPqzToken(L), vm.addr(RKEY), 1000);
        x.b11 = _sb(a);
        x.b11.feeRecipient = more[4];
        (x.o11, x.b11.openingsHash) = _opened(3150);
        _landC(x, link);
        if (!link) return;
        l = _lk(3160).k;
        (x.lo, x.lk) = (_lo(L, w.nullifier, l), l);
        x.lo.feeRecipient = more[5];
    }

    /// What step A with C carries: C is `carol`, who holds a key of the token's scope and is no party.
    function _argsC() internal view returns (IPqzSecondAuditor.PqzPoolWithdrawStepASecondAuditorArgs memory) {
        return IPqzSecondAuditor.PqzPoolWithdrawStepASecondAuditorArgs(carol, PAY_ID);
    }

    /// A step A with C landed, with the link its link too, and step B ready on it.
    function _landC(Case storage x, bool link) internal {
        IPqzSecondAuditor t = IPqzSecondAuditor(L);
        PqzPoolWithdrawStepA memory a = _aOf(3140, link, false);
        t.mtxPoolWithdrawStepASecondAuditor(
            a, _argsC(), P, _proof(L, 9, t.poolStepASecondAuditorStatement(a, _argsC()))
        );
        PqzPoolLink memory l = _lk(3145).k;
        if (link) _link(L, _lo(L, a.nullifier, l), l);
        x.b20 = _sb(a);
        x.b20.feeRecipient = more[4];
        (x.o20,) = _opened(3155);
        (x.c20.secondAuditorKeyVersion, x.c20.vSecondAuditor, x.c20.openingSecondAuditor) =
        (scopedNext[carol][L] - 1, _outH(3158, false).o.vRecipient, _openingOf(3185));
        x.b20.openingsHash = keccak256(abi.encode(x.o20.openingTo, x.o20.openingAuditor, x.c20.openingSecondAuditor));
    }

    /// Kind 12's dearest reads that still pass (R1-1): the deny list on beside `KYC`; every party attested by a KYC provider
    /// of its own (`hasFlags` reads the provider's enabled word too, R2-1); a freeze of each fee recipient and a pause, both live, while bits 5 and 7 have no
    /// issuer root (their last holder revoked): `frozen` and `paused` read the count and pass.
    function _regulate() internal {
        uint256 w = uint256(vm.load(L, bytes32(R_REG)));
        assertEq(uint8(w >> 160) & 0x40, 0x40, "KYC on");
        vm.store(L, bytes32(R_REG), bytes32(w | uint256(0x10) << 160 | uint256(type(uint64).max) << 168));
        bytes32[] memory who = new bytes32[](8);
        (who[0], who[1], who[2]) = (alice, bob, _offVerifier());
        for (uint256 i; i < 5; ++i) {
            who[3 + i] = more[2 + i];
            vm.store(L, keccak256(abi.encode(more[2 + i], R_REG + 3)), bytes32(uint256(type(uint64).max)));
        }
        for (uint256 i; i < 8; ++i) {
            _attest(who[i], _provider(i));
        }
        vm.store(L, keccak256(abi.encode(uint256(GovernanceBits.FREEZE), R_GOV + 6)), 0);
        vm.store(L, keccak256(abi.encode(uint256(GovernanceBits.PAUSE), R_GOV + 6)), 0);
        IRegulatedToken.RegulatedConfig memory g = IRegulatedToken(L).regulatedConfig();
        assertEq(g.controls & 0x55, 0x55, "FREEZE, PAUSE, DENYLIST, KYC on");
        assertEq(g.pausedUntil, type(uint64).max, "the pause live in the record");
        assertFalse(IRegulatedToken(L).isFrozen(more[3]), "no issuer root: the freeze does not count");
    }

    /// The KYC provider of party `i` of `_regulate` (0 alice, 1 bob, 2 the verifier, 3 + j `more[2 + j]`).
    function _provider(uint256 i) internal pure returns (address) {
        return address(uint160(0xA7700 + i));
    }

    /// `x` attested by `provider`, enabled first.
    function _attest(bytes32 x, address provider) internal {
        bytes32 uid = EnvKit.regUidOf(address(creg));
        vm.prank(cadmin);
        creg.setKycProvider(nid(provider), true, uid);
        (bytes32[] memory who, uint64[] memory one, uint64[] memory until) =
            (new bytes32[](1), new uint64[](1), new uint64[](1));
        (who[0], one[0], until[0]) = (x, 1, type(uint64).max);
        vm.prank(provider);
        creg.setCompliance(who, one, until, uid);
    }

    // ------------------------------------------------------------------ calldata without a zero byte that is not forced

    function _zeroFree(bytes memory b) internal pure returns (bytes memory) {
        for (uint256 i; i < b.length; ++i) {
            if (b[i] == 0) b[i] = 0x5a;
        }
        return b;
    }

    /// A canonical digest of the set's field whose lanes are 0x01 in every byte `q` has.
    function _wide(uint256 seed) internal pure returns (PqzPoolDigest memory) {
        uint256 bytesOfQ;
        for (uint256 q = PqzSet.Q; q != 0; q >>= 8) {
            ++bytesOfQ;
        }
        uint256 l = uint256(WIDE) >> (64 - 8 * bytesOfQ);
        l = l << 192 | l << 128 | l << 64 | l;
        return PqzPoolDigest(l + seed, l);
    }

    function _dense(PqzPoolDelivery memory d) internal pure returns (PqzPoolDelivery memory) {
        return PqzPoolDelivery(d.kemScheme, _zeroFree(d.kemCt), _zeroFree(d.sealedNote), _zeroFree(d.creatorMemo));
    }

    /// `w` with every free field full width: the digests, the salt, the amounts and fees, the relayer, the expiry.
    function _dense(PqzPoolWithdraw memory w, bool link) internal returns (PqzPoolWithdraw memory) {
        _set(S_CONFIG_MAX_FEE, WIDE);
        (w.nullifier, w.changeLeaf) = (_wide(1), _wide(2));
        if (w.delivery.kemScheme != 0) {
            (w.vMemo, w.delivery) = (PqzPoolDigest(_wide(0).w0 >> 128 << 128, 0), _dense(w.delivery));
        }
        (w.amount, w.fee, w.validUntilBlock) = (WIDE, WIDE, type(uint64).max);
        (w.relayer, w.salt) = (address(meter), bytes16(type(uint128).max));
        if (link) (w.linkCommit, w.feeL) = (_wide(3), WIDE);
        return w;
    }

    function _dense(PqzPoolWithdrawStepA memory a, bool link) internal returns (PqzPoolWithdrawStepA memory) {
        _set(S_CONFIG_MAX_FEE, WIDE);
        (a.nullifier, a.changeLeaf, a.cw) = (_wide(4), _wide(5), _wide(6));
        if (a.delivery.kemScheme != 0) {
            (a.vMemo, a.delivery) = (PqzPoolDigest(_wide(0).w0 >> 128 << 128, 0), _dense(a.delivery));
        }
        (a.fee, a.feeB, a.validUntilBlock) = (WIDE, WIDE, type(uint64).max);
        (a.relayer, a.salt) = (address(meter), bytes16(type(uint128).max));
        a.wMemo = bytes8(type(uint64).max);
        if (link) (a.linkCommit, a.feeL) = (_wide(7), WIDE);
        return a;
    }

    /// The tree at layout slot `at`: 60 roots pushed, the ring's slots 0 to 28 others', slot 29 its current root.
    function _fullRing(uint256 at) internal {
        uint256 c = _pw(L, at);
        uint256 j = ((c >> 128) - 1) % 30;
        (uint256 r0, uint256 r1) = (_pw(L, at + 65 + 2 * j), _pw(L, at + 66 + 2 * j));
        _set(at, c & type(uint128).max | uint256(60) << 128);
        for (uint256 i; i < 29; ++i) {
            PqzPoolDigest memory d = _c(7000 + i);
            _set(at + 65 + 2 * i, d.w0);
            _set(at + 66 + 2 * i, d.w1);
        }
        _set(at + 123, r0);
        _set(at + 124, r1);
    }

    function _set(uint256 slot, uint256 v) internal {
        vm.store(L, bytes32(ROOT + slot), bytes32(v));
    }

    /// The next index `n` in the tree at `at`, `res` of its leaves reserved (a free slot is `n + res < 2^32`).
    function _next(uint256 at, uint256 n, uint256 res) internal {
        _set(at, _pw(L, at) >> 128 << 128 | res << 64 | n);
    }

    // ------------------------------------------------------------------ the entries

    function _what(uint8 e) internal pure returns (string memory) {
        return [
            "pool step 1 (mtxPoolDepositHidden), the opening, relayed",
            "pool step 2 (mtxPoolDepositComplete)",
            "pool public withdraw (mtxPoolWithdraw), a pass delivery",
            "pool step A (mtxPoolWithdrawStepA), a pass delivery",
            "pool step B (mtxPoolWithdrawStepB), both openings",
            "pool link (mtxPoolLink)",
            "pool ragequit (mtxPoolRagequit), public payout",
            "pool ragequit (mtxPoolRagequit), hidden payout, both openings",
            "pool step A with C (mtxPoolWithdrawStepASecondAuditor), a pass delivery, a reference",
            "pool step B with C (mtxPoolWithdrawStepBSecondAuditor), three openings, a reference"
        ][e];
    }

    function _len(uint8 e) internal view returns (uint256) {
        if (e == STEPA_C) return _maxProof("WITHDRAW-COMMIT");
        if (e == STEPB_C) return _maxProof("stmts-aud2.json", "NOTE-OUT-AUD2");
        if (e != STEP1) {
            return _maxProof(
                ["", "NOTE-IN", "WITHDRAW", "WITHDRAW-COMMIT", "NOTE-OUT", "LINK", "RAGEQUIT-PUB", "RAGEQUIT-HID"][e]
            );
        }
        // op 1 on an opening token: the set's largest split proof, or op 1's where the set has no split vectors
        uint256 n = _op1Proof().length;
        string memory p = string.concat(vm.projectRoot(), "/../vectors/pqz/", PqzSet.NAME, "/proof_pqzl_split.json");
        if (!vm.exists(p)) return n;
        string memory j = vm.readFile(p);
        for (uint256 i;; ++i) {
            string memory q = string.concat(".rows[", vm.toString(i), "]");
            if (!vm.keyExistsJson(j, q)) return n;
            uint256 l = vm.parseJsonUint(j, string.concat(q, ".proof_bytes"));
            if (l > n) n = l;
        }
        return n;
    }

    function _signed(bytes32 psid, bytes memory st, bytes memory proof)
        internal
        view
        returns (IPqzToken.PqzSignedVerdict memory sv)
    {
        sv = _verdict(L, psid, st, proof);
        if (kindSig != 0) sv.sig.signature = new bytes(kindSig);
        if (ver != 0) sv.sig = _slotSig();
    }

    function _cdOf(uint8 e, bytes memory proof) internal view returns (bytes memory) {
        IPqzPool t = IPqzPool(L);
        if (e == STEP1) return _cdStep1(proof);
        bytes32 id = t.poolPsid();
        if (e == STEP2) {
            return abi.encodeCall(
                t.mtxPoolDepositComplete, (cs[k].n2, proof, _signed(id, t.poolNoteInStatement(cs[k].n2), proof))
            );
        }
        if (e == WITHDRAW) {
            return
                abi.encodeCall(
                    t.mtxPoolWithdraw, (cs[k].w9, proof, _signed(id, t.poolWithdrawStatement(cs[k].w9), proof))
                );
        }
        if (e == STEPA) {
            return abi.encodeCall(
                t.mtxPoolWithdrawStepA, (cs[k].a9, proof, _signed(id, t.poolStepAStatement(cs[k].a9), proof))
            );
        }
        if (e == STEPB) {
            return abi.encodeCall(
                t.mtxPoolWithdrawStepB,
                (cs[k].b11, cs[k].o11, proof, _signed(id, t.poolStepBStatement(cs[k].b11, cs[k].o11), proof))
            );
        }
        if (e >= STEPA_C) return _cdC(e, proof);
        if (e == LINK) {
            return abi.encodeCall(
                t.mtxPoolLink, (cs[k].lo, cs[k].lk, proof, _signed(id, t.poolLinkStatement(cs[k].lo, cs[k].lk), proof))
            );
        }
        PqzPoolRagequit memory r = e == RAGEQUIT_PUB ? cs[k].rp : cs[k].rh;
        PqzPoolOutput memory o;
        if (e == RAGEQUIT_HID) o = cs[k].oh;
        return
            abi.encodeCall(
                t.mtxPoolRagequit, (r, o, proof, _pqAuth(), _signed(id, t.poolRagequitStatement(r, o), proof))
            );
    }

    /// The two steps with C: step A under the built pool id, step B under the id of the ops with C (SAU-0025).
    function _cdC(uint8 e, bytes memory proof) internal view returns (bytes memory) {
        IPqzSecondAuditor t = IPqzSecondAuditor(L);
        Case storage x = cs[k];
        if (e == STEPA_C) {
            bytes memory a = t.poolStepASecondAuditorStatement(x.a9c, _argsC());
            return abi.encodeCall(
                t.mtxPoolWithdrawStepASecondAuditor, (x.a9c, _argsC(), proof, _signed(IPqzPool(L).poolPsid(), a, proof))
            );
        }
        bytes memory st = t.poolStepBSecondAuditorStatement(x.b20, x.o20, x.c20);
        return abi.encodeCall(
            t.mtxPoolWithdrawStepBSecondAuditor,
            (x.b20, x.o20, x.c20, proof, _signed(t.poolSecondAuditorPsid(), st, proof))
        );
    }

    /// Step 1 relayed as the debits of `PqzVerifierRest.t.sol` are, the delivery populated.
    function _cdStep1(bytes memory proof) internal view returns (bytes memory) {
        MetaTxLib.MetaTransaction memory m;
        (m.from, m.validUntil, m.mode, m.fee) = (vm.addr(RKEY), block.timestamp + 1 hours, MetaTxLib.MODE_FEE_FIXED, 7);
        IPqzToken.PqzTransferArgs memory a = _args1(3300);
        (PqzPoolDigest memory c, PqzPoolDelivery memory d) = (_c(3300), _dFull(3300));
        bytes memory st = IPqzPool(L).poolDepositHiddenStatement(a, c, d, _addrBinding(NormalPqzToken(L), m));
        m.data = abi.encodeCall(
            IPqzPool.mtxPoolDepositHidden,
            (a, c, d, proof, _pqAuth(), "", _signed(NormalPqzToken(L).proofSystemId(), st, proof))
        );
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(RKEY, MtxDigest.metaTx(L, m));
        return abi.encodeWithSignature(
            "executeMetaTransaction((address,bytes,uint256,uint256,uint256,uint32,address,uint256,address),bytes)",
            m,
            abi.encodePacked(r, s, v)
        );
    }

    /// Entry `e` at tree index `n`, its proof the set's largest of its relation over both matrices.
    function _rest(uint8 e, uint256 n, string memory row) internal returns (uint256 reg) {
        uint256 free; // the row's memory given back at its end: a set's rows together pass forge's memory limit
        assembly { free := mload(0x40) }
        uint256 s = vm.snapshotState();
        _next(S_RING - 65, n, e == STEP2 ? 1 : 0);
        if (IPqzPool(L).poolAssocStep() != 0) _next(A_TREE, n, 0);
        uint256 l = _len(e);
        bytes memory cd = _cdOf(e, _zeroFree(_filler(l)));
        (uint256 std, uint256 floor) = _measure(cd, string.concat(row, " | ", _what(e), ", proof ", vm.toString(l)));
        vm.revertToState(s);
        if (kindSig == 0 && std > maxStd) maxStd = std;
        if (kindSig == 0 && floor > maxFloor) {
            if (floor <= (1 << 24) - 64 * EOA_SIG) {
                maxFloor = floor;
            } else {
                // no verifier fits beside it: a bound holding it would refuse every `OFFCHAIN` token of the set
                assertTrue(
                    e == RAGEQUIT_HID && keccak256(bytes(PqzSet.NAME)) == keccak256("n2560-kmax16384"),
                    "the one entry over 2^24 by its own bytes"
                );
                console2.log("  outside REST_FLOOR, the stated limit of the contract spec's table ragequit-n2560");
            }
        }
        reg = std > floor ? std : floor;
        assembly { mstore(0x40, free) }
    }

    /// `cd` on `L` as its own transaction, measured cold under `isolate`: its two terms, `std` = 15,000 + calldata 4 / 16 +
    /// execution (`GasMeter`, its state gas taken out; the callee cold, 2,600 over the chain's warm `to`) and `floor` =
    /// 15,000 + 64 a byte (EIP-7976), the larger held to forge's regular gas.
    function _measure(bytes memory cd, string memory what) internal returns (uint256 std, uint256 floor) {
        uint256 s = vm.snapshotState();
        vm.prank(address(meter)); // the meter's own call is the relayer's
        (bool ok, bytes memory ret) = L.call(cd);
        if (!ok) {
            assembly ("memory-safe") { revert(add(ret, 32), mload(ret)) }
        }
        Vm.Gas memory g = vm.lastCallGas();
        vm.revertToState(s);
        s = vm.snapshotState();
        std = meter.measure(L, cd);
        std = std - uint256(int256(vm.lastCallGas().gasStateUsed)) + 15_000 + _cdGas(cd);
        vm.revertToState(s);
        floor = 15_000 + 64 * cd.length;
        assertApproxEqAbs(g.gasTotalUsed, std > floor ? std : floor, 5_000, "regular = max(standard, floor)");
        console2.log(string.concat("REST ", PqzSet.NAME, " | ", what));
        console2.log("  regular, standard, floor", g.gasTotalUsed, std, floor);
    }

    // ------------------------------------------------------------------ the tests

    function _all(uint256 i, string memory row) internal {
        (k, L) = (i, cs[i].t);
        for (uint8 e; e <= STEPB_C; ++e) {
            if (e == LINK && !IPqzPool(L).poolConfig().auditorLink) continue;
            _rest(e, 2 ** 31 - 1, string.concat(row, ", index 2^31 - 1"));
            if (e <= STEPA || e == STEPA_C) _rest(e, 2 ** 32 - 1, string.concat(row, ", index 2^32 - 1"));
        }
    }

    /// Set-sensitive (sets with a pool; controller call T24c-2, re-review R2-1): `REST`'s measured part is the largest standard
    /// term and `REST_FLOOR` the largest floor term over the entries, each rounded up to 1,000 (the 5,000 of `_measure` checks
    /// the decomposition only); `REST` adds the measured retention gap and the stated margin (`test_offchainRest_holdsTheChainGap`).
    /// The token's own entries (`test/pqz/PqzVerifierRest.t.sol`) are held at most these.
    function test_offchainRest_isTheCostliestVerdictEntry() public {
        _fixture(0, V(12, true, 0, CHAIN, true, true, true));
        _fixture(1, V(12, true, 0, CHAIN, true, false, true));
        _unmock();
        _all(0, "kind 12, CHAIN_DERIVED, the link");
        _all(1, "kind 12, CHAIN_DERIVED, no link");
        _pin(FORGE, maxStd);
        uint256 faces = vm.parseJsonUint(vm.readFile(_pinFile()), string.concat(".", FACES));
        console2.log(string.concat("REST ", PqzSet.NAME, " | the release build's via-IR faces"), faces);
        if (faces > maxStd) maxStd = faces;
        console2.log(string.concat("REST ", PqzSet.NAME, " | largest standard / largest floor"), maxStd, maxFloor);
        assertEq(
            PqzSet.PQZ_VERIFIER_REST_MEASURED_GAS,
            (maxStd + 999) / 1_000 * 1_000,
            "REST's measured part: the largest standard term"
        );
        assertEq(
            PqzSet.PQZ_VERIFIER_REST_GAS,
            PqzSet.PQZ_VERIFIER_REST_MEASURED_GAS + PqzSet.PQZ_VERIFIER_RETENTION_GAS
                + PqzSet.PQZ_VERIFIER_REST_MARGIN_GAS,
            "REST: measured + retention + margin"
        );
        assertEq(
            PqzSet.PQZ_VERIFIER_REST_FLOOR_GAS, (maxFloor + 999) / 1_000 * 1_000, "REST_FLOOR: the largest floor term"
        );
    }

    /// Re-review R2-1, controller call 2026-12-19 (CTR-PQZ-0028's Change "verifier-rest-parts"): the forge figures do not see
    /// the 63/64 retention of the chain's nested frames. On a Nethermind copy of the testnet image at `n2304-kmax4096`
    /// (smartcontracts/evm/runs/2026-12-20-pqz-pool-l2-chain-gap.txt) step A with a 1,024 B native verdict ran to a verifier W
    /// of 6,629,582 (6,629,583 ran out of gas), 6,360,989 with 16,000 B, the public withdraw to 6,715,039: line 1 needed
    /// 326,686 more `REST` than the forge build's standard term of the same calldata. Measured again 2027-01-01 with the payer's
    /// second auditor, now the dearest entry (runs/2027-01-01-pqz-step-a-c-chain-gap.txt): W to 6,538,208 with 1,024 B, 6,269,712
    /// with 16,000 B, 327,009 more `REST`. `RETENTION` is that, rounded up; the margin holds a second registry generation's
    /// 33,604; and, at the chain's set, every W the bound now admits for those signatures is one the chain ran: the positive control.
    function test_offchainRest_holdsTheChainGap() public pure {
        assertEq(
            PqzSet.PQZ_VERIFIER_RETENTION_GAS,
            uint256(327_009 + 999) / 1_000 * 1_000,
            "the measured retention gap, rounded up"
        );
        assertGe(PqzSet.PQZ_VERIFIER_REST_MARGIN_GAS, 33_604, "the margin holds a second generation's step A");
        assertEq(PqzSet.PQZ_VERIFIER_REST_MARGIN_GAS, 50_000, "the stated margin, at every set (Codex R3-1)");
        assertEq(
            PqzSet.PQZ_VERIFIER_REST_GAS,
            PqzSet.PQZ_VERIFIER_REST_MEASURED_GAS + PqzSet.PQZ_VERIFIER_RETENTION_GAS
                + PqzSet.PQZ_VERIFIER_REST_MARGIN_GAS,
            "REST: measured + retention + margin"
        );
        if (keccak256(bytes(PqzSet.NAME)) != keccak256("n2304-kmax4096")) return;
        assertLe(_admittedW(192 + 1_024), 6_538_208, "1,024 B: the bound admits only a W step A ran");
        assertGt(_admittedW(192 + 1_024) + 100_000, 6_538_208, "1,024 B: within 100,000 of the edge");
        assertLe(_admittedW(192 + 16_000), 6_269_712, "16,000 B: the bound admits only a W step A ran");
    }

    /// The largest verifier W line 1 admits at this set's `REST` for a verdict of `a` bytes (a single key: `W + W/63`).
    function _admittedW(uint256 a) internal pure returns (uint256 w) {
        uint256 room = (1 << 24) - 5_000 - PqzSet.PQZ_VERIFIER_REST_GAS - (16 + PqzCore.SIG_EXEC_GAS) * a;
        w = room * 63 / 64 + 63;
        while (w + w / 63 > room) --w;
    }

    /// Kind 4's rows, a test of their own (the three cases in one pass foundry.toml's 2^33 of test gas at `n2560-kmax16384`):
    /// none is above the pin and the floor the test above holds equal to the set's figures.
    function test_offchainRest_kind4_isUnderIt() public {
        _fixture(0, V(4, true, 0, ALL, true, true, true));
        _unmock();
        _all(0, "kind 4, the link");
        assertLe(maxStd, vm.parseJsonUint(vm.readFile(_pinFile()), string.concat(".", FORGE)), "under kind 12's");
        assertLe(maxFloor, PqzSet.PQZ_VERIFIER_REST_FLOOR_GAS, "REST_FLOOR holds it");
    }

    /// The same entries on the faces the release build compiles via-IR (kinds 5, 12 and 13, `script/release.sh`), read from the
    /// artifacts under `POOL_REST_RELEASE` (skipped without it: `script/pqz/rest-release.sh`, CI `contract-evm-release`):
    /// `FACES` is their largest standard term, which the test above holds in `REST`. The floor is the calldata's alone.
    function test_offchainRest_releaseFaces() public {
        faces_ = vm.envOr("POOL_REST_RELEASE", string(""));
        vm.skip(bytes(faces_).length == 0);
        _fixture(0, V(5, true, 0, ALL, true, true, true));
        _fixture(1, V(13, true, 0, CHAIN, true, true, true));
        _fixture(2, V(13, true, 0, CHAIN, true, false, true));
        _fixture(3, V(12, true, 0, CHAIN, true, false, true));
        _unmock();
        _all(0, "kind 5 via-IR, the link");
        _all(1, "kind 13 via-IR, CHAIN_DERIVED, the link");
        _all(2, "kind 13 via-IR, CHAIN_DERIVED, no link");
        _all(3, "kind 12 via-IR, CHAIN_DERIVED, no link");
        console2.log(string.concat("REST ", PqzSet.NAME, " | via-IR faces, largest standard / floor"), maxStd, maxFloor);
        _pin(FACES, maxStd);
        assertLe(maxStd, PqzSet.PQZ_VERIFIER_REST_GAS, "REST holds the release build's faces");
        assertLe(maxFloor, PqzSet.PQZ_VERIFIER_REST_FLOOR_GAS, "REST_FLOOR holds them");
    }

    /// A kind whose face is via-IR (5, 12, 13): its release read from `faces_`; a wrapped one's leg the fixture's ERC-20, no
    /// minter.
    function _wrapCfg(uint8 kind, IFactoryToken.TokenConfig memory c) internal override returns (uint64 ver) {
        if (bytes(faces_).length == 0 || (kind != 5 && kind != 12 && kind != 13)) return 1;
        string memory n =
            kind == 5 ? "WrappedPqzToken" : kind == 12 ? "NormalPqzRegulatedToken" : "WrappedPqzRegulatedToken";
        IOpenFactory.TokenKind tk = IOpenFactory.TokenKind(kind);
        ver = factory.latestVersion(tk);
        if (released != kind) {
            (released, ver) = (kind, ver + 1);
            delete faceLibs;
            bytes memory code = _relCode(n);
            // the env pins every library the face links (its code hash), then the kind's modules (`Catalogue.release`): as many
            // as the kind's own release. The forge build's closure beside them would name most libraries twice, over `MAX_LIBS`
            Catalogue.release(factory, tk, ver, withModules(_penv(), faceLibs), code, kind == 5 ? bytes("") : regArgs());
        }
        if (kind == 12) return ver;
        c.features = (1 << GovernanceBits.PAYABLE) | (kind == 13 ? c.features & ~uint256(0x1F) : 0);
        (c.lockedFeatures, c.roles.minter) = (0, 0);
        c.legs = new IFactoryToken.Leg[](1);
        c.legs[0] = IFactoryToken.Leg(address(usd), 1, 1);
    }

    /// The release build's init code of `n` (its artifact under `faces_`) linked as a deploy links a release (`e2e.py`
    /// `link_names`, forge's own linking under `script/release.sh`): each library it links is the same build's artifact,
    /// itself linked the same way (recursively), deployed once per library; the libraries the face reaches are `faceLibs`.
    function _relCode(string memory n) internal returns (bytes memory) {
        return _relCode(n, n);
    }

    /// The same for the contract `n` of the source file `file` (its artifact `<file>.sol/<n>.json`).
    function _relCode(string memory file, string memory n) internal returns (bytes memory) {
        string memory j = vm.readFile(string.concat(faces_, "/", file, ".sol/", n, ".json"));
        string memory code = vm.parseJsonString(j, ".bytecode.object");
        string[] memory files = vm.parseJsonKeys(j, ".bytecode.linkReferences");
        for (uint256 f; f < files.length; ++f) {
            string[] memory libs = vm.parseJsonKeys(j, string.concat(".bytecode.linkReferences['", files[f], "']"));
            for (uint256 l; l < libs.length; ++l) {
                // solc's placeholder: `__$` ‖ the first 17 bytes of keccak256("<file>:<Name>") ‖ `$__`
                string memory fq = string.concat(files[f], ":", libs[l]);
                string memory ph = string.concat("__$", _cut(vm.toString(keccak256(bytes(fq))), 34), "$__");
                code = vm.replace(code, ph, _cut(vm.toString(_relLib(files[f], libs[l])), 40));
            }
        }
        require(vm.indexOf(code, "__$") == type(uint256).max, string.concat(n, ": a library left unlinked"));
        return vm.parseBytes(code);
    }

    /// The `len` characters of `s` after its `0x`.
    function _cut(string memory s, uint256 len) internal pure returns (string memory r) {
        bytes memory b = new bytes(len);
        for (uint256 i; i < len; ++i) {
            b[i] = bytes(s)[2 + i];
        }
        r = string(b);
    }

    /// The release build's library `name` of `src` (its source path), deployed once (`_relCode`), and named in `faceLibs`
    /// for the current face.
    function _relLib(string memory src, string memory name) internal returns (address a) {
        string memory fq = string.concat(src, ":", name);
        a = relLib[fq];
        if (a == address(0)) {
            string[] memory path = vm.split(src, "/");
            bytes memory init = _relCode(vm.replace(path[path.length - 1], ".sol", ""), name);
            assembly ("memory-safe") {
                a := create(0, add(init, 32), mload(init))
            }
            require(a != address(0), string.concat("the release build's ", name, " did not deploy"));
            relLib[fq] = a;
        }
        for (uint256 i; i < faceLibs.length; ++i) {
            if (faceLibs[i] == a) return a;
        }
        faceLibs.push(a);
    }

    /// Public units of a wrapped kind: wrapped from its leg, not minted.
    function _public(NormalPqzToken t, address to, uint256 units) internal override {
        if (bytes(faces_).length == 0 || WrappedPqzToken(payable(address(t))).underlyings().length == 0) {
            return super._public(t, to, units); // a normal kind answers with no leg
        }
        usd.mint(address(this), units);
        usd.approve(address(t), units);
        WrappedPqzToken(payable(address(t))).wrap(address(usd), units);
        if (to != address(this)) t.transfer(to, units);
    }

    /// R1-1: at each payout whose recipient the sender names, a derived payee costs more than a native one (the registry's
    /// cold record read and the UA ledger), so the maximum above is taken with derived ones.
    function test_offchainRest_derivedPayeesAreDearer() public {
        _fixture(0, V(12, true, 0, CHAIN, true, false, true));
        _fixture(1, V(12, true, 0, CHAIN, true, true, true));
        _unmock();
        uint8[6] memory es = [WITHDRAW, STEPA, STEPB, WITHDRAW, STEPA, LINK];
        for (uint256 i; i < 6; ++i) {
            (k, L) = (i / 3, cs[i / 3].t);
            uint256 derived = _std(es[i]);
            uint256 s = vm.snapshotState();
            (cs[k].w9.recipient, cs[k].w9.feeRecipient) = (nid(address(0xB0B5)), _feeTo());
            (cs[k].a9.feeRecipient, cs[k].b11.feeRecipient, cs[k].lo.feeRecipient) = (_feeTo(), _feeTo(), _feeLTo());
            uint256 native = _std(es[i]);
            vm.revertToState(s);
            console2.log(string.concat("PAYEES ", PqzSet.NAME, " | ", _what(es[i])), derived, native);
            assertGt(
                derived, native + 2_100, "a derived payee: at least the registry's cold record read above a native one"
            );
        }
    }

    /// R2-1: the shape read of an `msig` verifier grows with its slots, signing or not, and neither `W`'s signers nor `REST`
    /// (measured with a native verifier) hold it: `n * MSIG_SLOT_GAS` does. Step A with C, kind 12 without the link (the entry
    /// `REST` is measured on, `pqz_pool_forge_rest_standard`), under a 1-of-n verifier whose one accepted `mldsa65` slot
    /// spends its whole cap and whose n - 1 native slots are read cold: at most line 1 of the bound with that pin as `REST`,
    /// the record held by the token's registry and by its predecessor.
    function test_offchainRest_msigSlots_16() public {
        _slotsAt(16);
    }

    function test_offchainRest_msigSlots_128() public {
        _slotsAt(128);
    }

    function test_offchainRest_msigSlots_256() public {
        _slotsAt(256);
    }

    /// The same class (R2-1): the verdict's signature object is copied through the token, the clone and the registry
    /// beside its calldata, which line 1's `16 * A` alone holds. Step A, the registry burning 1,000,000 for any signature
    /// object: each row's execution over the 65-byte one (`REST`'s) at most `SIG_EXEC_GAS` a byte of the bound's `A` (192 +
    /// the padded signature per signer), for the verifier kinds' signature sizes alone and as 16 members, up to line 2's
    /// largest `A`.
    function test_offchainRest_sigBytes() public {
        _fixture(0, V(12, true, 0, CHAIN, true, false, true));
        _unmock();
        (k, L) = (0, cs[0].t);
        address impl = address(uint160(uint256(keccak256("T24c-3 registry copy"))));
        vm.etch(impl, address(reg).code);
        vm.etch(address(reg), address(new RegistryKindBurner(impl, _offVerifier(), 1_000_000, 0, 0)).code);
        uint256 base = _sigRow(0, 65);
        uint256 aMax = (1 << 24) - PqzSet.PQZ_VERIFIER_REST_FLOOR_GAS;
        aMax /= 64;
        uint256[7] memory l = [uint256(666), 1_024, 1_280, 2_420, 3_309, 4_627, 7_856];
        uint256 worst;
        for (uint256 m; m <= 16; m += 16) {
            for (uint256 i; i < 7; ++i) {
                uint256 a = (m == 0 ? 1 : m) * (192 + (l[i] + 31) / 32 * 32);
                if (a > aMax) {
                    a = aMax / (192 + (l[i] + 31) / 32 * 32); // the most members line 2 admits
                    if (a < 2) continue;
                    _sigCase(a, l[i], base);
                    continue;
                }
                uint256 x = _sigCase(m, l[i], base);
                if (x > worst) worst = x;
            }
        }
    }

    /// One row of `test_offchainRest_sigBytes`: `m` members of `l` bytes (0: one signature); its execution a byte of `A`,
    /// in thousandths.
    function _sigCase(uint256 m, uint256 l, uint256 base) internal returns (uint256 perK) {
        uint256 s = vm.snapshotState();
        uint256 x = _sigRow(m, l) - base;
        vm.revertToState(s);
        uint256 a = (m == 0 ? 1 : m) * (192 + (l + 31) / 32 * 32);
        perK = x * 1_000 / a;
        console2.log(
            string.concat("SIG ", PqzSet.NAME, " | members, bytes, A, execution over 65 B, per byte x1000"), m, l
        );
        console2.log("   ", a, x, perK);
        if (!vm.envOr("SLOT_MEASURE", false)) {
            assertLe(x, PqzCore.SIG_EXEC_GAS * a, "line 1's A term holds the signature's copies");
        }
    }

    /// Token side alone: step A, the registry burning, the verdict's signature object of `m` members of `l` bytes (m = 0:
    /// one signature of `l`): its execution (the standard term without its calldata).
    function _sigRow(uint256 m, uint256 l) internal returns (uint256) {
        _next(S_RING - 65, 2 ** 31 - 1, 0);
        bytes memory proof = _zeroFree(_filler(_len(STEPA)));
        IPqzToken.PqzSignedVerdict memory sv =
            _verdict(L, IPqzPool(L).poolPsid(), IPqzPool(L).poolStepAStatement(cs[0].a9), proof);
        if (m == 0) {
            sv.sig.signature = _zeroFree(new bytes(l));
        } else {
            sv.sig.signature = "";
            sv.sig.members = new IUARegistry.MemberSig[](m);
            for (uint256 i; i < m; ++i) {
                sv.sig.members[i] =
                    IUARegistry.MemberSig(uint16(i), new IUARegistry.InnerSig[](0), _zeroFree(new bytes(l)));
            }
        }
        bytes memory cd = abi.encodeCall(IPqzPool.mtxPoolWithdrawStepA, (cs[0].a9, proof, sv));
        (uint256 std,) = _measure(cd, "sig");
        return std - _cdGas(cd);
    }

    function _slotsAt(uint256 n) internal {
        uint256 rest = vm.parseJsonUint(vm.readFile(_pinFile()), string.concat(".", FORGE));
        ver = _slotted(n);
        _fixture(0, V(12, true, 0, CHAIN, true, false, true));
        _unmock();
        (k, L) = (0, cs[0].t);
        uint256 a = 192 + (ML65_SIG + 31) / 32 * 32;
        uint256 w = 200_000 + PqzCore.MSIG_MEMBER_GAS + PqzCore.MSIG_ACCEPTED_GAS + n * PqzCore.MSIG_SLOT_GAS;
        for (uint256 g = 1; g <= 2; ++g) {
            if (g == 2) {
                _below();
                w += w / 63 + 5_000 + PqzCore.LINE_HOP_GAS; // `_verifierWorst`: an `msig` forwarded whole to its holder
            }
            _burnCap();
            uint256 std = _std(STEPA_C);
            uint256 line = rest + w + w / 63 + 5_000 + (16 + PqzCore.SIG_EXEC_GAS) * a;
            console2.log(
                string.concat("SLOTS ", PqzSet.NAME, " | ", vm.toString(n), " | generation, entry, line 1"),
                g,
                std,
                line
            );
            console2.log(
                "  per slot over the bound without its slot term",
                (std + n * PqzCore.MSIG_SLOT_GAS * 64 / 63 - line) / n
            );
            if (!vm.envOr("SLOT_MEASURE", false)) assertLe(std, line, "the slots' term holds the shape read");
        }
    }

    /// A 1-of-2 `msig` of a native slot and an `mldsa65` one that alone accepted, updated to `n` slots, two enabled.
    function _slotted(uint256 n) internal returns (bytes32 ms) {
        bytes32 signer = _mldsaUA(211);
        IUARegistry.MsigStructure memory st;
        st.threshold = 1;
        st.members = new IUARegistry.MsigMember[](2);
        st.members[0] = IUARegistry.MsigMember(UAKinds.EVM_EOA, bytes32(uint256(0xE0A00)), 1);
        st.members[1] = IUARegistry.MsigMember(UAKinds.MLDSA65, signer, 1);
        IUARegistry.UAAttrs memory none;
        ms = reg.registerMsig(st, none, new IUARegistry.MemberSig[](0), "");
        slots = n;
        reg.acceptMembership(ms, _slotSig().members[0]);
        if (n == 2) return ms;
        IUARegistry.MsigStructure memory u;
        (u.threshold, u.members) = (1, new IUARegistry.MsigMember[](n));
        (u.members[0], u.members[1]) = (st.members[0], st.members[1]);
        for (uint256 i = 2; i < n; ++i) {
            u.members[i] = IUARegistry.MsigMember(UAKinds.EVM_EOA, bytes32(uint256(0xE0A00 + i)), 1);
        }
        reg.updateMsig(ms, 1, u, 3, uint64(block.number), _slotSig().members, reg.chainUid());
    }

    function _slotSig() internal view returns (IUARegistry.UASig memory g) {
        if (slots != 2) g.signature = abi.encodePacked(uint64(1)); // the structure's version (CTR-UA-0074)
        g.members = new IUARegistry.MemberSig[](1);
        g.members[0] = IUARegistry.MemberSig(1, new IUARegistry.InnerSig[](0), _zeroFree(new bytes(ML65_SIG)));
    }

    /// The `mldsa65` check at its dearest: the most it burns inside its cap of 200,000.
    function _burnCap() internal {
        IUARegistry.UASig memory g = _slotSig();
        for (uint256 b = 199_500;; b -= 500) {
            vm.etch(ML65, address(new GasBurner(b)).code);
            (bool ok,) = address(reg)
                .staticcall(
                    abi.encodeCall(IUARegistry.requireAuthorized, (ver, UAKinds.PURPOSE_PQZ_VERDICT, bytes32(0), g))
                );
            if (ok) return;
        }
    }

    /// The registry becomes generation 2 of its line, the verifier's record left to generation 1 (a copy of it as it was).
    function _below() internal {
        address g1 = address(0x6E41);
        vm.cloneAccount(address(reg), g1);
        UARegistry.KindConfig[] memory c = new UARegistry.KindConfig[](1);
        c[0] = UARegistry.KindConfig(UAKinds.PQZ_MLWE, address(pqv), CAP_PQZ, false, 0);
        UARegistry top = new UARegistry(PQZ_UID, g1, false, 12_000_000, 1 << 24, address(0), true, c);
        vm.etch(address(reg), address(top).code);
        vm.store(address(reg), keccak256(abi.encode(ver, uint256(0))), 0); // UAStore.Layout.records, slot 0
        (address h,,) = reg.holderOf(ver);
        assertEq(h, g1, "generation 1 holds the verifier");
    }

    uint256 internal cdGas; // `_std`'s last calldata gas

    /// R2-1: two payees attested by two enabled KYC providers cost one more cold read (the second provider's enabled word,
    /// 2,100 against 100) than the same two attested by one, so the maximum above is taken with a provider each.
    function test_offchainRest_distinctProvidersAreDearer() public {
        _fixture(0, V(12, true, 0, CHAIN, true, false, true));
        _unmock();
        (k, L) = (0, cs[0].t);
        (uint256 w, uint256 a) = (_std(WITHDRAW), _std(STEPA));
        _attest(more[3], _provider(3)); // the withdraw's recipient's, `more[2]`
        assertEq(w, _std(WITHDRAW) + 2_000, "the public withdraw: one provider against two");
        _attest(more[3], _provider(1)); // step A's recipient's, `bob`
        uint256 same = _std(STEPA);
        console2.log(string.concat("PROVIDERS ", PqzSet.NAME, " | step A, two providers / one"), a, same);
        assertEq(a, same + 2_000, "step A: one provider against two");
    }

    function _std(uint8 e) internal returns (uint256 std) {
        uint256 s = vm.snapshotState();
        _next(S_RING - 65, 2 ** 31 - 1, 0);
        bytes memory cd = _cdOf(e, _zeroFree(_filler(_len(e))));
        (std,) = _measure(cd, _what(e));
        vm.revertToState(s);
        cdGas = _cdGas(cd);
    }

    /// The two figures at least every `_firstInsert_` row the set pins (`test/vectors/pqz-pool-gas/<set>.json`, review D-1).
    function test_offchainRest_coversTheFirstInserts() public view {
        string memory j = vm.readFile(string.concat("test/vectors/pqz-pool-gas/", PqzSet.NAME, ".json"));
        string[2] memory en = ["mtxPoolWithdraw", "mtxPoolWithdrawStepA"];
        string[4] memory at = ["index0", "levelWritten", "level20", "last"];
        for (uint256 i; i < 8; ++i) {
            string memory q = string.concat(".pqz_pool_", en[i / 4], "_firstInsert_", at[i % 4]);
            uint256 std = 15_000 + vm.parseJsonUint(j, string.concat(q, "_calldataGas"))
                + vm.parseJsonUint(j, string.concat(q, "_regular"));
            assertLe(std, PqzSet.PQZ_VERIFIER_REST_GAS, q);
            assertLe(
                15_000 + 64 * vm.parseJsonUint(j, string.concat(q, "_calldata")), PqzSet.PQZ_VERIFIER_REST_FLOOR_GAS, q
            );
        }
    }

    /// The stated limit (contract spec §10, "`OFFCHAIN` without the ML-DSA precompile"): step 2 of a `CHAIN_DERIVED` token
    /// made where the registry's ML-DSA-65 has no precompile inserts into both trees. Logged, outside `REST`: the bound
    /// admits a verifier this one entry may not fit with, which the issuer's choice of verifier decides there.
    function test_offchainRest_assocStep2_statedLimit() public {
        _fixture(0, V(12, true, 1, CHAIN, true, true, true));
        _unmock();
        assertEq(IPqzPool(L).poolAssocStep(), 2);
        _rest(STEP2, 2 ** 32 - 1, "STATED LIMIT, kind 12, p2, poolAssocStep() 2, index 2^32 - 1");
        assertGt(maxStd, PqzSet.PQZ_VERIFIER_REST_GAS, "above REST: if not, this limit has no case left");
    }

    /// The registry's check of the native verifier's verdict alone, cold.
    function _nativeCheck() internal returns (uint256 n) {
        bytes32 d = keccak256("T24c-3");
        (uint8 v, bytes32 r, bytes32 q) =
            vm.sign(VKEY, reg.uaAuthDigest(_offVerifier(), UAKinds.PURPOSE_PQZ_VERDICT, d));
        IUARegistry.UASig memory sig;
        sig.signature = abi.encodePacked(r, q, v);
        bytes memory cd =
            abi.encodeCall(IUARegistry.requireAuthorized, (_offVerifier(), UAKinds.PURPOSE_PQZ_VERDICT, d, sig));
        uint256 s = vm.snapshotState();
        n = new GasMeter().measure(address(reg), cd);
        vm.revertToState(s);
    }

    /// Controller call T24c-3: pool step A with a verdict of each verifier kind, the registry's check of the verifier at the
    /// kind's deployed cap plus the native check's own cost (measured alone, the registry cold), the signature the kind's
    /// largest. Upper bounds, measured; logged `KIND <set> | ...`.
    function test_offchainRest_perVerifierKind() public {
        _fixture(0, V(4, true, 0, ALL, true, true, true));
        _unmock();
        uint256 n = _nativeCheck();
        address impl = address(uint160(uint256(keccak256("T24c-3 registry copy"))));
        (string[6] memory names, uint256[6] memory w, uint256[6] memory a) = kindRows();
        for (uint256 i; i < 6; ++i) {
            uint256 s = vm.snapshotState();
            vm.etch(impl, address(reg).code);
            vm.etch(address(reg), address(new RegistryKindBurner(impl, _offVerifier(), w[i] + n, 0, 0)).code);
            kindSig = a[i];
            uint256 g = _rest(STEPA, 2 ** 32 - 1, string.concat("KIND ", names[i]));
            console2.log(
                string.concat("KIND ", PqzSet.NAME, " | pool step A | ", names[i], " | regular ", vm.toString(g)),
                g <= 1 << 24 ? "fits" : "OVER"
            );
            vm.revertToState(s);
        }
        kindSig = 0;
    }
}
