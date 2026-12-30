// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.20;

import {stdJson} from "forge-std/StdJson.sol";
import {V2Fixture} from "./helpers/V2Fixture.sol";
import {MockERC20} from "../helpers/Mocks.sol";
import {WrappedToken} from "../../src/metatx/WrappedToken.sol";
import {TokenStore} from "../../src/metatx/TokenStore.sol";
import {WrappedLib} from "../../src/metatx/WrappedLib.sol";
import {MtxPipelineLib} from "../../src/metatx/MtxPipelineLib.sol";
import {MetaTxLib} from "../../src/common/MetaTxLib.sol";
import {UAMetaTxBase, UAMetaTxBaseCore} from "../../src/metatx/UAMetaTxBase.sol";
import {GovernanceLib} from "../../src/governance/GovernanceLib.sol";
import {RegulatedLib} from "../../src/regulated/RegulatedLib.sol";
import {IRegulatedToken, IConfidentialTax} from "../../src/regulated/IRegulatedToken.sol";
import {PqzCore} from "../../src/pqz/PqzCore.sol";
import {ZetherLib} from "../../src/zether/ZetherLib.sol";
import {ZetherPoolStore} from "../../src/zether/pool/ZetherPoolStore.sol";
import {UAAdmin} from "../../src/governance/UAAdmin.sol";
import {ZetherTypes} from "../../src/zether/ZetherTypes.sol";
import {IZetherVerifier} from "../../src/zether/IZetherVerifier.sol";
import {PqzPoolStore} from "../../src/pqz/pool/PqzPoolStore.sol";
import {PqzPoolDigest} from "../../src/pqz/pool/PqzPoolTypes.sol";
import {UAStore} from "../../src/ua/UAStore.sol";

library NamespaceProbeIds {
    bytes32 internal constant U = 0xcafe00000000000000000000000000000000000000000000000000000000a11a;
    bytes32 internal constant V = 0xbeef00000000000000000000000000000000000000000000000000000000b22b;

    /// A `bytes` value of `len` bytes, its words `keccak256(len, j)`: distinct lengths tell two `bytes` fields apart.
    function blob(uint256 len) internal pure returns (bytes memory b) {
        for (uint256 j; 32 * j < len; ++j) {
            b = bytes.concat(b, keccak256(abi.encode(len, j)));
        }
        assembly ("memory-safe") { mstore(b, len) }
    }
}

/// Writes the fields of the registry's `UAStore.Layout` that `uaStore` pins, through the source's own accessor. Element 0 of
/// every array is written too, so a row's element 1 is held to its stride.
contract UAStoreRowsProbe {
    bytes32 internal constant U = NamespaceProbeIds.U;
    address internal constant T = address(uint160(uint256(NamespaceProbeIds.V)));

    function poke() external {
        UAStore.Layout storage s = UAStore.layout();
        (s.records[U].kind, s.records[U].registeredAt) = (0x71, 0x72);
        (s.records[U].keyPtr, s.records[U].index) = (address(0x73), 0x74);
        s.reg[U] = [address(0x75), address(0x76)];
        s.accepted[U] = 0x77;
        s.payKem[U][1][7] = [address(0x78), address(0x79)];
        s.payKemHash[U][1][7] = bytes32(uint256(0x7a));
        s.payKemList[U][1] = [uint256(0x7b), 0x7c];
        s.payReq[U][1][T].push().kemVersion = 0x7d;
        UAStore.PayReq storage q = s.payReq[U][1][T].push();
        (q.kemVersion, q.k, q.sig) = (0x7e, 0x7f, address(0x80));
        (q.aK[0], q.aK[1], q.kemPkHash) = (bytes32(uint256(0x81)), bytes32(uint256(0x82)), bytes32(uint256(0x83)));
    }
}

/// Writes every field of the five ERC-7201 namespaces through the source's own accessor, so the test reads where the
/// compiler put each one (spec §1.4, §10.4).
contract NamespaceProbe is UAMetaTxBase {
    address internal constant A = address(0xA11);
    address internal constant B = address(0xB22);
    /// Two derived UA ids, top 96 bits set, so a field that kept 20 bytes would not hold them.
    bytes32 internal constant U = NamespaceProbeIds.U;
    bytes32 internal constant V = NamespaceProbeIds.V;

    constructor() UAMetaTxBaseCore("P", bytes32(uint256(1)), address(0), address(0), false) {}

    function poke() external {
        TokenStore.TokenStorage storage t = TokenStore.$();
        (t.creator, t.version, t.kind, t.decimals, t.initialized) = (A, 0x71, 0x72, 0x73, true);
        (t.name, t.symbol) = ("N", "S");
        GovernanceLib.GovernanceStorage storage g = GovernanceLib.$();
        // every governance identity a UA id (CTR-GOV-0001 Change): the owner words and the mapping keys are `bytes32`
        (g.features, g.lockedFeatures, g.admin) = (0x81, 0x82, U);
        (g.grantDelay, g.adminGeneration) = (0x83, 0x84);
        (g.pendingAdmin, g.lastProposedAt, g.rescueTo) = (V, 0x85, B);
        (g.holderLevel, g.pendingLevel, g.levelEta) = (0x8d, 0x8e, 0x8f); // CTR-GOV-0038: bytes 20-30 of slot 4
        g.roles[1][U] = 2;
        (g.counts[1].holders, g.counts[1].roots) = (0x86, 0x87);
        (g.grants[1][U].grantorEpoch, g.grants[1][U].barred, g.grants[1][U].grantor) = (0x8c, true, V);
        g.epoch[1][U] = 0x88;
        g.pending[1][U] = GovernanceLib.PendingGrant(0x89, 0x8a, V, bytes32(uint256(0x8b)));
        WrappedLib.WrappedStorage storage w = WrappedLib.$();
        WrappedLib.Leg storage l = w.legs[1];
        (l.token, l.decimals, l.wrapEnabled, l.adjustable, l.capped) = (A, 0x91, true, true, true);
        (l.num, l.den, l.reserve, l.disableReason) = (0x92, 0x93, 0x94, bytes32(uint256(0x3d)));
        w.legIndex[A] = 0x95;
        w.pending = WrappedLib.PendingRate(0x96, 0x97, 0x98, 0x99);
        (w.legCount, w.rateDelay, w.maxRateStepBps, w.maxSupply) = (0x9a, 0x9b, 0x9c, 0x9d);
        l.ctl = 0x9e; // group 3l (wrap limits spec §5): byte 24 of slot a
        // round 3zc (CTR-GOV-0030): the wrap cap, the counter and the two pending caps, appended
        (w.maxWrapSupply, w.totalWrapped) = (0x9f, 0xa0);
        w.pendingMaxSupply = WrappedLib.CapChange(0xa4, 0xa5, 0xa6);
        w.pendingMaxWrapSupply = WrappedLib.CapChange(0xa7, 0xa8, 0xa9);
        _pokeWrapLimit();
        _pokeZetherPool();
        _ua().balance[bytes32(uint256(0xa1))] = 0xa2;
        _ua().cancelUsed[bytes32(uint256(0xa3))] = true;
        MtxPipelineLib._mtxStorage().nonce[bytes32(uint256(0xb1))][2] = 0xb2;
        // plan T83: `scaas.pay.records`, two records of `V` (amount 24 bytes, blockNumber 8: both bounds at their top)
        MtxPipelineLib._payRecords().records[V].push(MetaTxLib.PayRecord(U, type(uint192).max - 1, 0x0b));
        MtxPipelineLib._payRecords().records[V].push(MetaTxLib.PayRecord(V, 0x0c, type(uint64).max - 1));
        // plan T28: `scaas.regulated` (regulated-kinds spec §2.3)
        RegulatedLib.RegulatedStorage storage r = RegulatedLib.$();
        (r.complianceRegistry, r.controls, r.pausedUntil) = (B, 0xc1, 0xc2);
        (r.requiredFlags, r.deniedFlags, r.pauseCooldownUntil, r.termsHash) = (0xc3, 0xc4, 0xc5, bytes32(uint256(0xc6)));
        r.freezes[U] = RegulatedLib.FreezeRecord(0xc7, 0xc8, 0xc9, true, 0x3e, V, bytes32(uint256(0x3f)));
        (r.pauseAct, r.pauseRef, r.operatorRefs[U]) = (0x40, bytes32(uint256(0x41)), bytes32(uint256(0x42)));
        r.orders[U] = IRegulatedToken.OrderRecord(
            V, U, 0xca, true, 0xcb, 0xcc, bytes32(uint256(0x38)), bytes32(uint256(0x39)), bytes32(uint256(0x3a))
        );
        // pay-meta-tax T39 (spec §6.2): +5 `taxRecipient`, +6 `TaxRate`
        (r.taxRecipient, r.taxRate) = (bytes32(uint256(0xc0)), IRegulatedToken.TaxRate(0xbd, 0xbe, 0xbf, 0x3b));
        r.listFlags[U] = 0xce; // round 3s (spec 2026-11-10-token-lists.md §4.1, §8): +7 `listFlags`, appended
        // the taxed confidential payment (PTX-0005 to PTX-0008): +8 .. +12, appended
        r.taxClasses[3] = RegulatedLib.TaxClassState(
            IConfidentialTax.TaxTerms(0x21, 0x22, 0x23, 0x24, 0x25),
            IConfidentialTax.TaxTerms(0x26, 0x27, 0x28, 0x29, 0x2a),
            0x2b,
            0x2c,
            0x3c
        );
        (r.usedTaxClasses, r.minAmt, r.pendingMinAmt, r.minAmtEta) = (0x2d, 0x2e, 0x2f, 0x30);
        (r.feeRateLo, r.feeFloor, r.pendingFeeRateLo, r.pendingFeeFloor, r.feeFloorsEta) =
        (0x31, 0x32, 0x33, 0x34, 0x35);
        r.defaultTaxAccount = bytes32(uint256(0x36));
        r.taxAccounts[U] = bytes32(uint256(0x37));
        // the versions of the tax words (PFS-0013): the numbers in free bytes, +13 .. +16 appended
        (r.minAmtVersion, r.feeFloorsVersion) = (0x3d, 0x3e);
        r.taxClassRows[3][5] = RegulatedLib.ClassRow(0x3f, 0x40, 0x41, 0x42, 0x43, 0x44);
        r.minAmtRows[5] = RegulatedLib.MinAmtRow(0x45, 0x46);
        r.feeFloorsRows[5] = RegulatedLib.FeeFloorsRow(0x47, 0x48, 0x49);
        r.taxRateRows[5] = RegulatedLib.TaxRateRow(0x4a, 0x4b);
        // plan T19c (no-decryption-oracle spec §4.4, §4.7): `scaas.pqz` and `scaas.zether`, read by `ua-rs` from the pin
        PqzCore.PqzStorage storage q = PqzCore.$();
        (q.pqz, q.disclosureMode, q.auditorMode, q.verifier) =
        (A, ZetherTypes.DisclosureMode.COMPACT, ZetherTypes.AuditorMode.OPTIONAL, B);
        (q.psid, q.shieldScale, q.maxShielded, q.confidentialFee) = (bytes32(uint256(0xd1)), 0xd2, 0xd3, 0xd4);
        (q.totalShielded, q.auditorUA, q.minDecoyFee) = (0xd5, V, 0xd6);
        // group 3f (PQZ verifier mode spec §3, §4.4): the mode at byte 22 of slot 0, the verifier state appended
        (q.pqzVerifyMode, q.pqzVerifierUA, q.pqzVerifierShape) = (1, U, bytes32(uint256(0xd7)));
        (q.pqzVerifierEpoch, q.pqzVerifierFixed, q.noticePeriod, q.eta) = (0xd8, true, 0xd9, 0xda);
        (q.pqzPendingVerifier, q.pqzProposer, q.pqzProposerGeneration) = (V, bytes32(uint256(0xdb)), 0xdc);
        // group 3g T52 (KV-6): the account per `(ua, key version)`, `sendCounter` per UA
        PqzCore.Account storage qa = q.acct[U][7];
        (qa.pendingCount, qa.rolled, qa.floor, qa.cleared) = (0xe1, 0xe2, 0xe3, 0xe4);
        (qa.accBlob, qa.accU, qa.accV, qa.accUnits, qa.flags) = (B, 0xe5, 0xe6, 0xe7, 0xe8);
        (q.sendCounter[U], qa.accHash) = (0xe9, bytes32(uint256(0xea)));
        qa.pending[3] = 0xeb;
        (qa.accWords[0], qa.accWords[1]) = (0xec, 0xed);
        // group 3h T58 (pqz-proof-path spec §2.2, §6): the account's `lastDebit`, the debit record appended
        (qa.lastDebit, q.debitRec[U][7]) = (0xdd, PqzCore.DebitRecord(0xde, 0xdf, bytes32(uint256(0xa1be))));
        q.proofStore = 1; // group 3h T60: byte 23 of slot 0
        (q.pqzOwnKey, q.pqzOpening, qa.rollSeq) = (true, true, 0xb7); // the three-key model: bytes 24, 25 of slot 0; beside lastDebit
        // round 3t (CTR-PQZ-0036, verifier fee spec §4): slots 20-22 appended
        (q.verifierFee, q.verifierFeeMax, q.verifierFeePending, q.verifierFeeEta) = (0xb1, 0xb2, 0xb3, 0xb4);
        (q.verifierFeeProposer, q.verifierFeeProposerGeneration) = (bytes32(uint256(0xb5)), 0xb6);
        // set-auditor A4 (spec §6, CTR-PQZ-0043): the epoch at byte 26 of slot 0, the proposal in slot 22's free bytes and after
        (q.auditorEpoch, q.auditorEta, q.auditorProposerRoleEpoch) = (0xa1a1, 0xa1a2, 0xa1a3);
        (q.auditorProposer, q.pendingAuditorUA) = (bytes32(uint256(0xa1a4)), bytes32(uint256(0xa1a5)));
        (q.auditorUAs[7], q.entryAuditorMeta[V]) = (bytes32(uint256(0xa1a6)), PqzCore.AuditorMeta(0xa1a7, 2, true));
        // the taxed payment (PTX-0034): the blobs' records and the fee of the landing, appended
        q.taxedBlobs[A] = PqzCore.TaxedRecord(
            PqzCore.TaxedBlob(B, 0xa1a8, 0x0c, 2, true, true, true, true, true, true), bytes32(uint256(0xa1ab))
        );
        q.verifierFeeVersion = 0xa1a9;
        q.verifierFeeRows[7] = PqzCore.VerifierFeeRow(0xa1aa, 0xa1b6, 0xa1b7);
        // the auditor by sender (ABS-0003, ABS-0004, ABS-0008): byte 30 of slot 0, the meta word in place, the rest appended
        q.auditorList = true;
        q.pqzProofCarry = 1; // CTR-PQZ-0082: byte 31 of slot 0
        q.listedAuditors[U] = PqzCore.ListedAuditor(true, true, 0xa1ac, 0xa1ad);
        (q.auditorKeyOwner[V], q.uaAuditors[U]) = (bytes32(uint256(0xa1ae)), bytes32(uint256(0xa1af)));
        (q.uaGroups[U], q.groupAuditors[7]) = (0xa1b0, bytes32(uint256(0xa1b1)));
        q.entryAuditorUA[V] = bytes32(uint256(0xa1b2));
        // PFS-0009, PFS-0031
        q.shieldPayers[U][7][9][2] = PqzCore.ShieldRecord(B, 0xa1b9);
        q.shieldPayerUAs[U][7][9][2] = bytes32(uint256(0xa1ba));
        q.verifierUAs[7] = bytes32(uint256(0xa1bb));
        // the second auditor (SAU-0034, SAU-0038): eight maps, appended
        (q.entrySecondAuditor[V], q.entrySecondAuditorMeta[V]) = (U, 0xa1c0);
        q.entrySecondAuditorPayId[V] = bytes32(uint256(0xa1c1));
        q.secondAuditorEntries[U] = [bytes32(uint256(0xa1c2)), bytes32(uint256(0xa1c3))];
        q.secondAuditorPtrs[V] = PqzCore.EntryPtr({
            blob: A,
            verifierFeeVersion: 0xa1c8,
            publicFee: true,
            termsVersion: 0xa1c5,
            minAmtVersion: 0xa1c6,
            feeFloorsVersion: 0xa1c7
        });
        q.secondAuditorMemos[V] = NamespaceProbeIds.blob(57);
        q.secondAuditorTaxedBlobs[V] = PqzCore.TaxedBlob(B, 0xa1ca, 0xcb, 0xcc, true, true, true, true, true, true);
        q.secondAuditorOther[V] = B; // SAU-0078
        q.entryPtr[V] = PqzCore.EntryPtr({
            blob: A,
            verifierFeeVersion: 0xa1b8,
            publicFee: true,
            termsVersion: 0xa1b3,
            minAmtVersion: 0xa1b4,
            feeFloorsVersion: 0xa1b5
        });
        (q.memos[V], q.memos[U]) = (NamespaceProbeIds.blob(58), NamespaceProbeIds.blob(21));
        ZetherLib.ZetherStorage storage z = ZetherLib.$();
        (z.verifier, z.disclosureMode, z.auditorMode) =
        (IZetherVerifier(A), ZetherTypes.DisclosureMode.COMPACT, ZetherTypes.AuditorMode.OPTIONAL);
        (z.shieldScale, z.maxShielded, z.confidentialFee, z.totalShielded) = (0xf1, 0xf2, 0xf3, 0xf4);
        (z.auditorKey, z.psid, z.p, z.minDecoyFee) = (NamespaceProbeIds.blob(124), bytes32(uint256(0xf5)), 0xf6, 0xf7);
        ZetherLib.Account storage za = z.acct[ZetherTypes.UA.wrap(U)];
        (za.accC, za.accD) = (NamespaceProbeIds.blob(128), NamespaceProbeIds.blob(127));
        (za.pendC, za.pendD) = (NamespaceProbeIds.blob(126), NamespaceProbeIds.blob(125));
        (za.accSeq, za.pendingSeq, za.lastRolledPendingSeq, za.sendCounter) = (0xf8, 0xf9, 0xfa, 0xfb);
        (za.modeNonce, za.mode) = (0xfc, ZetherTypes.RollOverMode.OWNER_ONLY);
        z.entries[V] = NamespaceProbeIds.blob(200);
        z.entryPtrs[V] =
            ZetherLib.EntryPtr({ptr: B, termsVersion: 0xf9ae, minAmtVersion: 0xf9af, feeFloorsVersion: 0xf9b0});
        (z.memos[V], z.memos[U]) = (NamespaceProbeIds.blob(33), NamespaceProbeIds.blob(20));
        // set-auditor A2 (spec §6, CTR-ZTH-0095): the epoch at byte 22 of slot 0, the proposal and the history appended
        (z.auditorEpoch, z.auditorEta, z.auditorProposerRoleEpoch) = (0xf9a1, 0xf9a2, 0xf9a3);
        (z.auditorProposer, z.pendingAuditorKeyHash) = (bytes32(uint256(0xf9a4)), bytes32(uint256(0xf9a5)));
        z.auditorKeys[7] = NamespaceProbeIds.blob(129);
        // the auditor list (ABS-0003, ABS-0004, ABS-0008): the entry's word grew above the epoch, the rest appended
        (z.auditorList, z.entryAuditorMeta[V]) = (true, ZetherLib.AuditorMeta(0xf9a6, 2, true));
        z.listedAuditors[V] = ZetherLib.ListedAuditor(true, 0xf9a9, NamespaceProbeIds.blob(123));
        (z.uaAuditors[U], z.uaGroups[U]) = (bytes32(uint256(0xf9aa)), 0xf9ab);
        (z.groupAuditors[7], z.entryAuditorUA[V]) = (bytes32(uint256(0xf9ac)), bytes32(uint256(0xf9ad)));
        // the taxed payment (ZTX-0023): the record and the credit index, appended
        z.entryRecords[V] = ZetherLib.EntryRecord(A, 0xf9, 0xfa, 0xf9a7, U, bytes32(uint256(0xf9a8)));
        z.creditRefs[ZetherTypes.UA.wrap(U)][3] = V;
        z.shieldRecords[ZetherTypes.UA.wrap(U)][5] = ZetherLib.ShieldRecord(A, 0xf9b1, 0xf9b2, bytes32(uint256(0xf9b3)));
        // the second auditor (SAU-0034, SAU-0038): eight maps, appended
        (z.entrySecondAuditor[V], z.entrySecondAuditorMeta[V]) = (U, 0xf9b4);
        z.entrySecondAuditorPayId[V] = bytes32(uint256(0xf9b5));
        z.secondAuditorEntries[U] = [bytes32(uint256(0xf9b6)), bytes32(uint256(0xf9b7))];
        z.secondAuditorRecords[V] = NamespaceProbeIds.blob(817);
        z.secondAuditorPtrs[V] =
            ZetherLib.EntryPtr({ptr: A, termsVersion: 0xf9b8, minAmtVersion: 0xf9b9, feeFloorsVersion: 0xf9ba});
        z.secondAuditorMemos[V] = NamespaceProbeIds.blob(57);
        z.secondAuditorTaxRecords[V] = ZetherLib.SecondAuditorTaxRecord(B, 0xfd, 0xfe, bytes32(uint256(0xf9bb)));
    }

    /// zether-pool L2 Task 4 (ZAP-0004): every field of `scaas.zether.pool`, a mapping at the probe's keys.
    function _pokeZetherPool() internal {
        ZetherPoolStore.Layout storage z = ZetherPoolStore.$();
        (z.poolOn, z.ragequitMode, z.auditorLink, z.associationMode, z.depositProofSystem) =
        (true, 0x11, true, 0x12, 0x13);
        (z.aspUA, z.poolId, z.sinkKey) = (U, 0x14, NamespaceProbeIds.blob(128));
        for (uint256 i; i < 3; ++i) {
            z.denominations.push(uint64(i + 1));
        }
        (z.nextIndex, z.rootCount, z.spendCount, z.deliveryCount) = (0x15, 0x16, 0x17, 0x18);
        (z.frontier[0], z.frontier[31], z.roots[0], z.roots[29]) =
        (bytes32(uint256(0x19)), bytes32(uint256(0x1a)), bytes32(uint256(0x1b)), bytes32(uint256(0x1c)));
        (z.leaves[uint256(U)], z.nullifiers[V], z.withdrawMemos[V]) =
        (bytes32(uint256(0x1d)), 0x1e, bytes32(uint256(0x1f)));
        z.spends[uint256(U)] = bytes32(uint256(0x20));
        z.deposits[V] = ZetherPoolStore.Deposit(
            U, bytes32(uint256(0x21)), 0x22, 0x23, 2, true, 0x3132333435363738, bytes32(uint256(0x43))
        );
        z.depositLabels.push(bytes32(uint256(0x31)));
        z.depositLabels.push(bytes32(uint256(0x32)));
        z.poolNonce[U] = 0x24;
        z.deliveries[uint256(U)] = ZetherPoolStore.Delivery(0x25, A);
        (z.assocFrontier[0], z.assocFrontier[31], z.assocRoots[0], z.assocRoots[29]) =
        (bytes32(uint256(0x26)), bytes32(uint256(0x27)), bytes32(uint256(0x28)), bytes32(uint256(0x29)));
        (z.assocEpoch, z.assocWindow, z.aspSeq) = (0x2a, 0x2b, 0x2c);
        (z.aspRoots[0], z.aspRoots[29]) = (bytes32(uint256(0x2d)), bytes32(uint256(0x2e)));
        z.auditorLinks[V] = ZetherPoolStore.AuditorLink(B, 0x2f);
        z.poolCredits[V] = ZetherPoolStore.Credit(A, 0x30, NamespaceProbeIds.blob(640));
        // ZPX-0012: the two appended maps
        z.poolTaxCredits[V] = ZetherPoolStore.TaxCredit(B, 0x33);
        z.poolTaxRecords[V] = ZetherPoolStore.TaxRecord(
            0x34,
            0x35,
            A,
            0x39,
            0x3a,
            0x3b,
            U,
            V,
            bytes32(uint256(0x36)),
            bytes32(uint256(0x37)),
            bytes24(uint192(0x38))
        );
        // SAU-0038, SAU-0039: the payouts with a second auditor, three appended maps
        z.poolCreditsSecondAuditor[V] = ZetherPoolStore.Credit(B, 0x44, NamespaceProbeIds.blob(768));
        z.poolTaxCreditsSecondAuditor[V] = ZetherPoolStore.TaxCredit(A, 0x45);
        ZetherPoolStore.TaxRecord storage x = z.poolTaxRecordsSecondAuditor[V];
        (x.taxClass, x.flags, x.envelopes, x.payId) = (0x46, 0x47, B, bytes32(uint256(0x48)));
    }

    /// Group 3l (wrap limits spec §5, R26): `scaas.wraplimit`, leg 1's two config words and two token-wide window words by
    /// field, `U`'s quota word on leg 1, its member byte, the pending.
    function _pokeWrapLimit() internal {
        WrappedLib.WrapLimitStorage storage x = WrappedLib.wl();
        WrappedLib.LegConfig storage c = x.config[1];
        (c.wrapShortPerUser, c.wrapShortTokenWide, c.wrapShortPeriodMin, c.wrapLongPerUser) =
        (0x101, 0x102, 0x103, 0x104);
        (c.wrapLongTokenWide, c.wrapLongPeriodMin, c.unitExp, c.decayDays) = (0x105, 0x106, 0x07, 0x108);
        (c.unwrapShortPerUser, c.unwrapShortTokenWide, c.unwrapShortPeriodMin, c.unwrapLongPerUser) =
        (0x109, 0x10a, 0x10b, 0x10c);
        (c.unwrapLongTokenWide, c.unwrapLongPeriodMin, c.unitExpCopy, c.decayDaysCopy) = (0x10d, 0x10e, 0x0f, 0x110);
        WrappedLib.TokenWindow storage t = x.total[1][0];
        (t.shortStart, t.shortUsed, t.longStart, t.longUsed) = (0x111, 0x112, 0x113, 0x114);
        t = x.total[1][1];
        (t.shortStart, t.shortUsed, t.longStart, t.longUsed) = (0x115, 0x116, 0x117, 0x118);
        x.quota[U][1] = 0x119;
        x.member[U] = 3;
        (x.pendingCommit, x.pendingEta, x.pendingGeneration) = (bytes32(uint256(0x11a)), 0x11b, 0x11c);
    }
}

/// Round 3r T5 (admin-not-owner spec §5.1): writes `scaas.admin` through `UAAdmin`'s own accessor.
contract AdminProbe is UAAdmin {
    function _adminRouter() internal pure override returns (address) {}

    function _requireChainWord(bytes32) internal pure override {}

    function poke() external {
        AdminStorage storage s = _adminStorage();
        (s.admin, s.pendingAdmin, s.adminGeneration) = (NamespaceProbeIds.U, NamespaceProbeIds.V, 0x12345678);
    }
}

/// Writes the PQZ pool's fields (`scaas.pqz.pool`, PQP-0004, PQP-0009) through `PqzPoolStore.layout()`.
contract PqzPoolProbe {
    bytes32 internal constant U = NamespaceProbeIds.U;

    function poke() external {
        PqzPoolStore.Layout storage l = PqzPoolStore.layout();
        PqzPoolStore.Deposit storage d = l.deposits[7];
        PqzPoolStore.Spend storage sp = l.spends[U];
        PqzPoolStore.StepA storage a = l.stepA[U];
        PqzPoolStore.Delivery storage dl = l.deliveries[7];
        PqzPoolStore.Link storage k = l.links[U];
        l.notes.nextIndex = 0x51;
        l.notes.reservedLeaves = 0x52;
        l.notes.rootCount = 0x53;
        l.notes.frontier[0].w0 = 0x54;
        l.notes.frontier[31].w1 = 0x55;
        l.notes.roots[0].w0 = 0x56;
        l.notes.roots[29].w1 = 0x57;
        l.notes.leaves[7].w1 = 0x58;
        l.depositCount = 0x59;
        l.deliveryCount = 0x5a;
        l.assocEpoch = 0x5b;
        l.aspSeq = 0x5c;
        d.depositor = U;
        d.entryRef = bytes32(uint256(0x61));
        d.commitment.w0 = 0x62;
        d.commitment.w1 = 0x63;
        d.salt = bytes16(uint128(0x64));
        d.sendCounter = 0x65;
        d.keyVersion = 0x66;
        d.denomination = 0x67;
        d.leafIndex = 0x68;
        d.source = 2;
        d.status = 1;
        d.excluded = true;
        d.excludeRef = bytes32(uint256(0x44));
        // CTR-PQZ-0083: every landing's proof hash
        (d.proofHash, sp.proofHash, a.proofHash) =
        (bytes32(uint256(0x45)), bytes32(uint256(0x46)), bytes32(uint256(0x47)));
        l.depositsOf[U].push(1);
        l.depositsOf[U].push(2);
        l.depositsOf[U].push(3);
        sp.outBlob = address(0xB0B);
        sp.auditorEpoch = 0x71;
        sp.w = 0x72;
        sp.salt = bytes16(uint128(0x73));
        sp.fee = 0x74;
        sp.changeIndex = 0x75;
        sp.kind = 3;
        sp.vMemo[0] = 0x76;
        sp.vMemo[1] = 0x77;
        sp.recipient = bytes32(uint256(0x78));
        sp.feeRecipient = bytes32(uint256(0x79));
        a.cw.w0 = 0x81;
        a.cw.w1 = 0x82;
        a.recipient = bytes32(uint256(0x83));
        a.wMemo = bytes8(uint64(0x84));
        a.feeB = 0x85;
        a.auditorEpoch = 0x86;
        a.consumed = true;
        l.completedDeposit.push(1);
        l.completedDeposit.push(2);
        l.spendKey.push(U);
        for (uint8 i = 1; i <= 4; ++i) {
            l.spendEvent.push(i);
        }
        dl.leafIndex = 0x91;
        dl.depositNo = 0x92;
        dl.pointer = address(0xC0C);
        k.linkCommit.w0 = 0xa1;
        k.linkCommit.w1 = 0xa2;
        k.blob = address(0xD0D);
        k.feeL = 0xa3;
        k.auditorEpoch = 0xa4;
        k.linked = true;
        k.keyVersion = 0xa5;
        (k.pqzVerifierEpoch, k.proofHash) = (0xa6, bytes32(uint256(0xa7)));
        l.assoc.nextIndex = 0xb1;
        l.assoc.frontier[0].w0 = 0xb2;
        l.assoc.roots[0].w0 = 0xb3;
        l.assoc.leaves[7].w0 = 0xb4;
        l.assocNodes[3][5].w1 = 0xb5;
        l.aspRoots[0].w0 = 0xb6;
        l.aspRoots[29].w1 = 0xb7;
        l.pi[0] = 0xc1;
        l.pi[5] = 0xc2;
        l.config.mode = 1;
        (l.config.hashMatrix, l.config.hashKind, l.config.ragequitMode) = (0xe6, 0xe7, 0xe8); // review B-5
        l.config.associationMode = 2;
        l.config.aspUA = U;
        l.config.auditorLink = true;
        l.config.denominations.push(0xd1);
        l.config.denominations.push(0xd2);
        l.config.maxFee = 0xd3;
        l.on = true;
        l.sinkPointer = address(0xe1);
        l.withdrawForm = 2;
        l.assocStep = 1;
        l.psid = bytes32(uint256(0xe2));
        PqzPoolStore.SinkCredit storage sc = l.sinkCredit[7];
        (sc.blob, sc.uOff, sc.vOff, sc.consumed) = (address(0xe3), 0xe4, 0xe5, true);
        PqzPoolStore.StepASecondAuditor storage c = l.stepASecondAuditor[U];
        (c.secondAuditorUA, c.entryRef) = (bytes32(uint256(0xf8)), bytes32(uint256(0xf9)));
        (c.a.cw, c.a.recipient, c.a.wMemo) = (PqzPoolDigest(0xf1, 0xf2), bytes32(uint256(0xf3)), bytes8(uint64(0xf4)));
        (c.a.feeB, c.a.auditorEpoch, c.a.consumed, c.a.proofHash) = (0xf5, 0xf6, true, bytes32(uint256(0xf7)));
    }
}

/// @title Ghim storage layout của từng implementation v2 (TW2 §10.1): indexer và storage proof đọc `reserve`.
/// @notice So `storageLayout` của artifact solc (`extra_output`) với `test/v2/layout/<Contract>.json` đã commit
///         (nhãn, slot, offset). Đổi layout là đổi file pin — có chủ ý, trong cùng commit.
contract LayoutTest is V2Fixture {
    using stdJson for string;

    function _pin(string memory file, string memory name) internal view {
        string memory art =
            vm.readFile(string.concat("./", vm.envOr("FOUNDRY_OUT", string("out")), "/", file, ".sol/", name, ".json"));
        string memory pin = vm.readFile(string.concat("./test/v2/layout/", name, ".json"));
        string[] memory pl = pin.readStringArray(".labels");
        string[] memory ps = pin.readStringArray(".slots");
        uint256[] memory po = pin.readUintArray(".offsets");
        for (uint256 i; i < pl.length; ++i) {
            string memory e = string.concat(".storageLayout.storage[", vm.toString(i), "]");
            assertEq(art.readString(string.concat(e, ".label")), pl[i], name);
            assertEq(art.readString(string.concat(e, ".slot")), ps[i], name);
            assertEq(art.readUint(string.concat(e, ".offset")), po[i], name);
        }
        // no variable appended past the pin
        assertFalse(vm.keyExistsJson(art, string.concat(".storageLayout.storage[", vm.toString(pl.length), "]")), name);
    }

    function test_storageLayoutIsPinned() public view {
        _pin("NormalToken", "NormalToken");
        _pin("WrappedToken", "WrappedToken");
        _pin("NormalZetherToken", "NormalZetherToken"); // the Zether layer lives in `scaas.zether`
        _pin("WrappedZetherToken", "WrappedZetherToken");
        _pin("NormalPqzToken", "NormalPqzToken"); // the PQZ layer lives in `scaas.pqz`
        _pin("WrappedPqzToken", "WrappedPqzToken");
        _pin("SCaaSDex", "SCaaSDex"); // its state lives in `scaas.dex`
        _pin("SCaaSDexLiquidityModule", "SCaaSDexLiquidityModule"); // the DEX's layout (M6): none of its own
        _pin("GovernanceRouter", "GovernanceRouter"); // no state of its own: nonces in `scaas.metatx`, the pair transient
        // PWR-0018 (a): the index struct keeps its five maps at the slots they had as variables (`_rec` 8, which the Zether
        // state vectors read, then the four after it); recorded on the factory before the move
        _pinFlat("OpenFactory", "OpenFactory");
    }

    /// A pin being read: its three lists, the next row, the artifact, the contract's name.
    struct Flat {
        string[] l;
        string[] s;
        uint256[] o;
        uint256 k;
        string art;
        string name;
    }

    /// As `_pin`, with a top-level struct flattened into its members, each at the struct's slot plus its own: the pin
    /// names the members where the variables were, so a struct declared in their place leaves it unchanged.
    function _pinFlat(string memory file, string memory name) internal view {
        string memory pin = vm.readFile(string.concat("./test/v2/layout/", name, ".json"));
        Flat memory p = Flat(
            pin.readStringArray(".labels"),
            pin.readStringArray(".slots"),
            pin.readUintArray(".offsets"),
            0,
            vm.readFile(string.concat("./", vm.envOr("FOUNDRY_OUT", string("out")), "/", file, ".sol/", name, ".json")),
            name
        );
        for (uint256 i; vm.keyExistsJson(p.art, string.concat(".storageLayout.storage[", vm.toString(i), "]")); ++i) {
            string memory e = string.concat(".storageLayout.storage[", vm.toString(i), "]");
            string memory t = p.art.readString(string.concat(e, ".type"));
            if (!_isStruct(t)) {
                _flatEq(p, e, 0);
                continue;
            }
            uint256 base = vm.parseUint(p.art.readString(string.concat(e, ".slot")));
            string memory m = string.concat(".storageLayout.types['", t, "'].members");
            for (uint256 j; vm.keyExistsJson(p.art, string.concat(m, "[", vm.toString(j), "]")); ++j) {
                _flatEq(p, string.concat(m, "[", vm.toString(j), "]"), base);
            }
        }
        assertEq(p.k, p.l.length, string.concat(name, ": fewer variables than the pin"));
    }

    function _flatEq(Flat memory p, string memory e, uint256 base) internal pure {
        assertLt(p.k, p.l.length, string.concat(p.name, ": a variable appended past the pin"));
        assertEq(p.art.readString(string.concat(e, ".label")), p.l[p.k], p.name);
        assertEq(vm.toString(base + vm.parseUint(p.art.readString(string.concat(e, ".slot")))), p.s[p.k], p.name);
        assertEq(p.art.readUint(string.concat(e, ".offset")), p.o[p.k], p.name);
        ++p.k;
    }

    function _isStruct(string memory t) internal pure returns (bool) {
        bytes memory b = bytes(t);
        bytes memory p = "t_struct(";
        if (b.length < p.length) return false;
        for (uint256 i; i < p.length; ++i) {
            if (b[i] != p[i]) return false;
        }
        return true;
    }

    /// One field of a namespace: its label, the keys of the mapping it sits in (0 = none; `k2` the inner key), the value
    /// `NamespaceProbe.poke` wrote and its width in bytes.
    struct F {
        string label;
        uint256 k1;
        uint256 k2;
        uint256 value;
        uint256 width;
    }

    /// Spec §1.4, §10.4: each namespace's root is ERC-7201 of its id, and each field sits at the pinned slot, inner slot
    /// and byte (`test/v2/layout/namespaces.json`), read with `vm.load` after a write through the source's accessor.
    function test_namespaceRootsAndOffsetsArePinned() public {
        NamespaceProbe p = new NamespaceProbe();
        p.poke();
        uint256 a = uint160(address(0xA11));
        uint256 b = uint160(address(0xB22));
        F[] memory f = new F[](7);
        f[0] = F("creator", 0, 0, a, 20);
        f[1] = F("version", 0, 0, 0x71, 8);
        f[2] = F("kind", 0, 0, 0x72, 1);
        f[3] = F("decimals", 0, 0, 0x73, 1);
        f[4] = F("initialized", 0, 0, 1, 1);
        f[5] = F("name", 0, 0, uint256(bytes32("N")) | 2, 32);
        f[6] = F("symbol", 0, 0, uint256(bytes32("S")) | 2, 32);
        _ns(address(p), "token", "scaas.token", f);
        uint256 u = uint256(NamespaceProbeIds.U);
        uint256 v = uint256(NamespaceProbeIds.V);
        f = new F[](22);
        f[0] = F("features", 0, 0, 0x81, 32);
        f[1] = F("lockedFeatures", 0, 0, 0x82, 32);
        f[2] = F("admin", 0, 0, u, 32);
        f[3] = F("pendingAdmin", 0, 0, v, 32);
        f[4] = F("grantDelay", 0, 0, 0x83, 8);
        f[5] = F("adminGeneration", 0, 0, 0x84, 4);
        f[6] = F("lastProposedAt", 0, 0, 0x85, 8);
        f[7] = F("roles[1][A]", 1, u, 2, 1);
        f[8] = F("counts[1].holders", 1, 0, 0x86, 16);
        f[9] = F("counts[1].roots", 1, 0, 0x87, 16);
        f[10] = F("grants[1][A].grantorEpoch", 1, u, 0x8c, 4);
        f[11] = F("grants[1][A].barred", 1, u, 1, 1);
        f[12] = F("grants[1][A].grantor", 1, u, v, 32);
        f[13] = F("epoch[1][A]", 1, u, 0x88, 4);
        f[14] = F("pending[1][A].eta", 1, u, 0x89, 8);
        f[15] = F("pending[1][A].generation", 1, u, 0x8a, 4);
        f[16] = F("pending[1][A].proposer", 1, u, v, 32);
        f[17] = F("pending[1][A].commit", 1, u, 0x8b, 32);
        f[18] = F("rescueTo", 0, 0, b, 20);
        f[19] = F("holderLevel", 0, 0, 0x8d, 1);
        f[20] = F("pendingLevel", 0, 0, 0x8e, 1);
        f[21] = F("levelEta", 0, 0, 0x8f, 8);
        _ns(address(p), "governance", "scaas.governance", f);
        f = new F[](14);
        f[0] = F("legs[1].token", 1, 0, a, 20);
        f[1] = F("legs[1].decimals", 1, 0, 0x91, 1);
        f[2] = F("legs[1].wrapEnabled", 1, 0, 1, 1);
        f[3] = F("legs[1].adjustable", 1, 0, 1, 1);
        f[4] = F("legs[1].num", 1, 0, 0x92, 12);
        f[5] = F("legs[1].den", 1, 0, 0x93, 12);
        f[6] = F("legs[1].reserve", 1, 0, 0x94, 32);
        f[7] = F("legIndex[A]", a, 0, 0x95, 32);
        f[8] = F("pending.leg", 0, 0, 0x96, 1);
        f[9] = F("pending.num", 0, 0, 0x97, 12);
        f[10] = F("pending.den", 0, 0, 0x98, 12);
        f[11] = F("pending.eta", 0, 0, 0x99, 7);
        f[12] = F("legCount", 0, 0, 0x9a, 1);
        f[13] = F("rateDelay", 0, 0, 0x9b, 4);
        f = _more(f, F("maxRateStepBps", 0, 0, 0x9c, 2));
        f = _more(f, F("legs[1].capped", 1, 0, 1, 1)); // governance T9 (spec §5.2): appended, `reserve` unmoved
        f = _more(f, F("maxSupply", 0, 0, 0x9d, 32));
        f = _more(f, F("legs[1].ctl", 1, 0, 0x9e, 1)); // group 3l: appended, slots b and c unmoved
        // round 3zc (CTR-GOV-0030): appended after `maxSupply`, nothing before them moved
        f = _more(f, F("maxWrapSupply", 0, 0, 0x9f, 32));
        f = _more(f, F("totalWrapped", 0, 0, 0xa0, 32));
        f = _more(f, F("pendingMaxSupply.value", 0, 0, 0xa4, 32));
        f = _more(f, F("pendingMaxSupply.eta", 0, 0, 0xa5, 8));
        f = _more(f, F("pendingMaxSupply.generation", 0, 0, 0xa6, 4));
        f = _more(f, F("pendingMaxWrapSupply.value", 0, 0, 0xa7, 32));
        f = _more(f, F("pendingMaxWrapSupply.eta", 0, 0, 0xa8, 8));
        f = _more(f, F("pendingMaxWrapSupply.generation", 0, 0, 0xa9, 4));
        f = _more(f, F("legs[1].disableReason", 1, 0, 0x3d, 32)); // PFS-0023: appended
        _ns(address(p), "underlying", "scaas.underlying", f);
        _wrapLimitPinned(address(p), u);
        f = new F[](2);
        f[0] = F("balance[0xa1]", 0xa1, 0, 0xa2, 32);
        f[1] = F("cancelUsed[0xa3]", 0xa3, 0, 1, 1);
        _ns(address(p), "uaLedger", "scaas.ua.ledger", f);
        f = new F[](1);
        f[0] = F("nonce[0xb1][2]", 0xb1, 2, 0xb2, 32);
        _ns(address(p), "metatx", "scaas.metatx", f);
        _payRecordsPinned(address(p));
        f = new F[](17);
        f[0] = F("complianceRegistry", 0, 0, b, 20);
        f[1] = F("controls", 0, 0, 0xc1, 1);
        f[2] = F("pausedUntil", 0, 0, 0xc2, 8);
        f[3] = F("requiredFlags", 0, 0, 0xc3, 8);
        f[4] = F("deniedFlags", 0, 0, 0xc4, 8);
        f[5] = F("pauseCooldownUntil", 0, 0, 0xc5, 8);
        f[6] = F("termsHash", 0, 0, 0xc6, 32);
        f[7] = F("freezes[A].until", u, 0, 0xc7, 8);
        f[8] = F("freezes[A].episodeStart", u, 0, 0xc8, 8);
        f[9] = F("freezes[A].issuerCooldownUntil", u, 0, 0xc9, 8);
        f[10] = F("freezes[A].recordBacked", u, 0, 1, 1);
        f[11] = F("freezes[A].recordId", u, 0, v, 32);
        f[12] = F("orders[A].subject", u, 0, v, 32);
        f[13] = F("orders[A].beneficiary", u, 0, u, 32);
        f[14] = F("orders[A].freezeUntil", u, 0, 0xca, 8);
        f[15] = F("orders[A].revoked", u, 0, 1, 1);
        f[16] = F("orders[A].maxAmount", u, 0, 0xcb, 32);
        f = _more(f, F("orders[A].executed", u, 0, 0xcc, 32));
        f = _more(f, F("taxRecipient", 0, 0, 0xc0, 32));
        f = _more(f, F("taxRate.ratePpm", 0, 0, 0xbd, 4));
        f = _more(f, F("taxRate.pendingPpm", 0, 0, 0xbe, 4));
        f = _more(f, F("taxRate.eta", 0, 0, 0xbf, 8));
        f = _more(f, F("listFlags[A]", u, 0, 0xce, 1)); // round 3s: appended, slots +0..+6 unmoved
        f = _fromStatePinned(_confTaxPinned(f, u), u);
        _ns(address(p), "regulated", "scaas.regulated", f);
        // plan T19c: a `bytes` row's value is its length; a `mapping` row's `k2` is the key of the struct member's mapping
        f = new F[](29);
        f[0] = F("pqz", 0, 0, a, 20);
        f[1] = F("disclosureMode", 0, 0, 1, 1);
        f[2] = F("auditorMode", 0, 0, 2, 1);
        f[3] = F("verifier", 0, 0, b, 20);
        f[4] = F("psid", 0, 0, 0xd1, 32);
        f[5] = F("shieldScale", 0, 0, 0xd2, 32);
        f[6] = F("maxShielded", 0, 0, 0xd3, 32);
        f[7] = F("confidentialFee", 0, 0, 0xd4, 32);
        f[8] = F("totalShielded", 0, 0, 0xd5, 32);
        f[9] = F("auditorUA", 0, 0, v, 32);
        f[10] = F("acct[U][7].pendingCount", u, 0, 0xe1, 8);
        f[11] = F("acct[U][7].rolled", u, 0, 0xe2, 8);
        f[12] = F("acct[U][7].floor", u, 0, 0xe3, 8);
        f[13] = F("acct[U][7].cleared", u, 0, 0xe4, 8);
        f[14] = F("acct[U][7].accBlob", u, 0, b, 20);
        f[15] = F("acct[U][7].accU", u, 0, 0xe5, 2);
        f[16] = F("acct[U][7].accV", u, 0, 0xe6, 2);
        f[17] = F("acct[U][7].accUnits", u, 0, 0xe7, 4);
        f[18] = F("acct[U][7].flags", u, 0, 0xe8, 1);
        f[19] = F("acct[U][7].lastDebit", u, 0, 0xdd, 8);
        f[20] = F("acct[U][7].accHash", u, 0, 0xea, 32);
        f[21] = F("acct[U][7].pending[3]", u, 3, 0xeb, 32);
        f[22] = F("acct[U][7].accWords[0]", u, 0, 0xec, 32);
        f[23] = F("acct[U][7].accWords[1]", u, 0, 0xed, 32);
        f[24] = F("entryPtr[V]", v, 0, a, 20);
        f[25] = F("memos[V]", v, 0, 58, 32);
        f[26] = F("memos[U]", u, 0, 21, 32);
        f[27] = F("minDecoyFee", 0, 0, 0xd6, 32);
        f[28] = F("sendCounter[U]", u, 0, 0xe9, 8);
        f = _more(f, F("pqzVerifyMode", 0, 0, 1, 1));
        f = _more(f, F("pqzVerifierUA", 0, 0, u, 32));
        f = _more(f, F("pqzVerifierShape", 0, 0, 0xd7, 32));
        f = _more(f, F("pqzVerifierEpoch", 0, 0, 0xd8, 4));
        f = _more(f, F("pqzVerifierFixed", 0, 0, 1, 1));
        f = _more(f, F("noticePeriod", 0, 0, 0xd9, 8));
        f = _more(f, F("eta", 0, 0, 0xda, 8));
        f = _more(f, F("pqzPendingVerifier", 0, 0, v, 32));
        f = _more(f, F("pqzProposer", 0, 0, 0xdb, 32));
        f = _more(f, F("pqzProposerGeneration", 0, 0, 0xdc, 4));
        f = _more(f, F("debitRec[U][7].w0", u, 0, 0xde, 32));
        f = _more(f, F("debitRec[U][7].w1", u, 0, 0xdf, 32));
        f = _more(f, F("proofStore", 0, 0, 1, 1));
        f = _more(f, F("verifierFee", 0, 0, 0xb1, 8));
        f = _more(f, F("verifierFeeMax", 0, 0, 0xb2, 8));
        f = _more(f, F("verifierFeePending", 0, 0, 0xb3, 8));
        f = _more(f, F("verifierFeeEta", 0, 0, 0xb4, 8));
        f = _more(f, F("verifierFeeProposer", 0, 0, 0xb5, 32));
        f = _more(f, F("verifierFeeProposerGeneration", 0, 0, 0xb6, 4));
        f = _more(f, F("pqzOwnKey", 0, 0, 1, 1));
        f = _more(f, F("pqzOpening", 0, 0, 1, 1));
        f = _more(f, F("acct[U][7].rollSeq", u, 0, 0xb7, 8));
        f = _more(f, F("auditorEpoch", 0, 0, 0xa1a1, 4));
        f = _more(f, F("auditorEta", 0, 0, 0xa1a2, 8));
        f = _more(f, F("auditorProposerRoleEpoch", 0, 0, 0xa1a3, 4));
        f = _more(f, F("auditorProposer", 0, 0, 0xa1a4, 32));
        f = _more(f, F("pendingAuditorUA", 0, 0, 0xa1a5, 32));
        f = _more(f, F("auditorUAs[E]", 7, 0, 0xa1a6, 32));
        f = _more(f, F("entryAuditorMeta[V].epoch", v, 0, 0xa1a7, 4));
        f = _more(f, F("taxedBlobs[A].other", a, 0, b, 20));
        f = _more(f, F("taxedBlobs[A].auditorEpoch", a, 0, 0xa1a8, 4));
        f = _more(f, F("taxedBlobs[A].taxClass", a, 0, 0x0c, 1));
        f = _more(f, F("taxedBlobs[A].part", a, 0, 2, 1));
        f = _more(f, F("taxedBlobs[A].opening", a, 0, 1, 1));
        f = _more(f, F("taxedBlobs[A].auditorOn", a, 0, 1, 1));
        f = _more(f, F("taxedBlobs[A].feeLeg", a, 0, 1, 1));
        f = _more(f, F("taxedBlobs[A].envelope0", a, 0, 1, 1));
        f = _more(f, F("taxedBlobs[A].envelope1", a, 0, 1, 1));
        f = _more(f, F("taxedBlobs[A].sealedRef", a, 0, 1, 1));
        f = _more(f, F("verifierFeeRows[E].fee", 7, 0, 0xa1aa, 8));
        f = _more(f, F("verifierFeeRows[E].fromBlock", 7, 0, 0xa1b6, 8));
        f = _more(f, F("verifierFeeRows[E].inForceFrom", 7, 0, 0xa1b7, 8));
        f = _more(f, F("auditorList", 0, 0, 1, 1));
        f = _more(f, F("entryAuditorMeta[V].auditorCheck", v, 0, 2, 1));
        f = _more(f, F("entryAuditorMeta[V].shared", v, 0, 1, 1));
        f = _more(f, F("taxedBlobs[A].auditorUA", a, 0, 0xa1ab, 32));
        f = _more(f, F("listedAuditors[U].enrolled", u, 0, 1, 1));
        f = _more(f, F("listedAuditors[U].enabled", u, 0, 1, 1));
        f = _more(f, F("listedAuditors[U].eta", u, 0, 0xa1ac, 8));
        f = _more(f, F("listedAuditors[U].keyVersion", u, 0, 0xa1ad, 8));
        f = _more(f, F("auditorKeyOwner[V]", v, 0, 0xa1ae, 32));
        f = _more(f, F("uaAuditors[U]", u, 0, 0xa1af, 32));
        f = _more(f, F("uaGroups[U]", u, 0, 0xa1b0, 4));
        f = _more(f, F("groupAuditors[E]", 7, 0, 0xa1b1, 32));
        f = _more(f, F("entryAuditorUA[V]", v, 0, 0xa1b2, 32));
        // payment from state (PFS-0009, PFS-0011, PFS-0015, PFS-0031): free bytes and appended words
        f = _more(f, F("verifierFeeVersion", 0, 0, 0xa1a9, 2));
        f = _more(f, F("entryPtr[V].termsVersion", v, 0, 0xa1b3, 2));
        f = _more(f, F("entryPtr[V].minAmtVersion", v, 0, 0xa1b4, 2));
        f = _more(f, F("entryPtr[V].feeFloorsVersion", v, 0, 0xa1b5, 2));
        f = _more(f, F("entryPtr[V].verifierFeeVersion", v, 0, 0xa1b8, 2));
        f = _more(f, F("entryPtr[V].publicFee", v, 0, 1, 1));
        f = _more(f, F("shieldPayers[U][7][9][2].payer", u, 9, b, 20));
        f = _more(f, F("shieldPayers[U][7][9][2].amount", u, 9, 0xa1b9, 8));
        f = _more(f, F("shieldPayerUAs[U][7][9][2]", u, 9, 0xa1ba, 32));
        f = _more(f, F("verifierUAs[E]", 7, 0, 0xa1bb, 32));
        f = _more(f, F("pqzProofCarry", 0, 0, 1, 1));
        f = _more(f, F("debitRec[U][7].proofHash", u, 0, 0xa1be, 32));
        // the second auditor (SAU-0034, SAU-0038): eight maps, appended
        f = _more(f, F("entrySecondAuditor[V]", v, 0, u, 32));
        f = _more(f, F("entrySecondAuditorMeta[V]", v, 0, 0xa1c0, 32));
        f = _more(f, F("entrySecondAuditorPayId[V]", v, 0, 0xa1c1, 32));
        f = _more(f, F("secondAuditorEntries[U].length", u, 0, 2, 32));
        f = _more(f, F("secondAuditorPtrs[V]", v, 0, a, 20));
        f = _more(f, F("secondAuditorPtrs[V].termsVersion", v, 0, 0xa1c5, 2));
        f = _more(f, F("secondAuditorPtrs[V].minAmtVersion", v, 0, 0xa1c6, 2));
        f = _more(f, F("secondAuditorPtrs[V].feeFloorsVersion", v, 0, 0xa1c7, 2));
        f = _more(f, F("secondAuditorPtrs[V].verifierFeeVersion", v, 0, 0xa1c8, 2));
        f = _more(f, F("secondAuditorPtrs[V].publicFee", v, 0, 1, 1));
        f = _more(f, F("secondAuditorMemos[V]", v, 0, 57, 32));
        f = _more(f, F("secondAuditorTaxedBlobs[V].other", v, 0, b, 20));
        f = _more(f, F("secondAuditorTaxedBlobs[V].auditorEpoch", v, 0, 0xa1ca, 4));
        f = _more(f, F("secondAuditorTaxedBlobs[V].taxClass", v, 0, 0xcb, 1));
        f = _more(f, F("secondAuditorTaxedBlobs[V].part", v, 0, 0xcc, 1));
        f = _more(f, F("secondAuditorTaxedBlobs[V].opening", v, 0, 1, 1));
        f = _more(f, F("secondAuditorTaxedBlobs[V].auditorOn", v, 0, 1, 1));
        f = _more(f, F("secondAuditorTaxedBlobs[V].feeLeg", v, 0, 1, 1));
        f = _more(f, F("secondAuditorTaxedBlobs[V].envelope0", v, 0, 1, 1));
        f = _more(f, F("secondAuditorTaxedBlobs[V].envelope1", v, 0, 1, 1));
        f = _more(f, F("secondAuditorTaxedBlobs[V].sealedRef", v, 0, 1, 1));
        f = _more(f, F("secondAuditorOther[V]", v, 0, b, 20));
        _ns(address(p), "pqz", "scaas.pqz", f);
        f = new F[](25);
        f[0] = F("verifier", 0, 0, a, 20);
        f[1] = F("disclosureMode", 0, 0, 1, 1);
        f[2] = F("auditorMode", 0, 0, 2, 1);
        f[3] = F("shieldScale", 0, 0, 0xf1, 32);
        f[4] = F("maxShielded", 0, 0, 0xf2, 32);
        f[5] = F("confidentialFee", 0, 0, 0xf3, 32);
        f[6] = F("totalShielded", 0, 0, 0xf4, 32);
        f[7] = F("auditorKey", 0, 0, 124, 32);
        f[8] = F("psid", 0, 0, 0xf5, 32);
        f[9] = F("p", 0, 0, 0xf6, 32);
        f[10] = F("acct[U].accC", u, 0, 128, 32);
        f[11] = F("acct[U].accD", u, 0, 127, 32);
        f[12] = F("acct[U].pendC", u, 0, 126, 32);
        f[13] = F("acct[U].pendD", u, 0, 125, 32);
        f[14] = F("acct[U].accSeq", u, 0, 0xf8, 8);
        f[15] = F("acct[U].pendingSeq", u, 0, 0xf9, 8);
        f[16] = F("acct[U].lastRolledPendingSeq", u, 0, 0xfa, 8);
        f[17] = F("acct[U].sendCounter", u, 0, 0xfb, 8);
        f[18] = F("acct[U].modeNonce", u, 0, 0xfc, 8);
        f[19] = F("acct[U].mode", u, 0, 1, 1);
        f[20] = F("entries[V]", v, 0, 200, 32);
        f[21] = F("entryPtrs[V]", v, 0, b, 20);
        f[22] = F("memos[V]", v, 0, 33, 32);
        f[23] = F("memos[U]", u, 0, 20, 32);
        f[24] = F("minDecoyFee", 0, 0, 0xf7, 32);
        f = _more(f, F("auditorEpoch", 0, 0, 0xf9a1, 4));
        f = _more(f, F("auditorEta", 0, 0, 0xf9a2, 8));
        f = _more(f, F("auditorProposerRoleEpoch", 0, 0, 0xf9a3, 4));
        f = _more(f, F("auditorProposer", 0, 0, 0xf9a4, 32));
        f = _more(f, F("pendingAuditorKeyHash", 0, 0, 0xf9a5, 32));
        f = _more(f, F("auditorKeys[E]", 7, 0, 129, 32));
        f = _more(f, F("entryAuditorEpoch[V]", v, 0, 0xf9a6, 4));
        f = _more(f, F("entryRecords[V].envelopes", v, 0, a, 20));
        f = _more(f, F("entryRecords[V].taxClass", v, 0, 0xf9, 1));
        f = _more(f, F("entryRecords[V].flags", v, 0, 0xfa, 1));
        f = _more(f, F("entryRecords[V].sendCounter", v, 0, 0xf9a7, 8));
        f = _more(f, F("entryRecords[V].fromUA", v, 0, u, 32));
        f = _more(f, F("entryRecords[V].payId", v, 0, 0xf9a8, 32));
        f = _more(f, F("creditRefs[U][3]", u, 3, v, 32));
        f = _more(f, F("auditorList", 0, 0, 1, 1));
        f = _more(f, F("entryAuditorMeta[V].auditorCheck", v, 0, 2, 1));
        f = _more(f, F("entryAuditorMeta[V].shared", v, 0, 1, 1));
        f = _more(f, F("listedAuditors[V].enabled", v, 0, 1, 1));
        f = _more(f, F("listedAuditors[V].eta", v, 0, 0xf9a9, 8));
        f = _more(f, F("listedAuditors[V].key", v, 0, 123, 32));
        f = _more(f, F("uaAuditors[U]", u, 0, 0xf9aa, 32));
        f = _more(f, F("uaGroups[U]", u, 0, 0xf9ab, 4));
        f = _more(f, F("groupAuditors[G]", 7, 0, 0xf9ac, 32));
        f = _more(f, F("entryAuditorUA[V]", v, 0, 0xf9ad, 32));
        // payment from state (PFS-0008, PFS-0011): free bytes and an appended map
        f = _more(f, F("entryPtrs[V].termsVersion", v, 0, 0xf9ae, 2));
        f = _more(f, F("entryPtrs[V].minAmtVersion", v, 0, 0xf9af, 2));
        f = _more(f, F("entryPtrs[V].feeFloorsVersion", v, 0, 0xf9b0, 2));
        f = _more(f, F("shieldRecords[U][5].payer", u, 5, a, 20));
        f = _more(f, F("shieldRecords[U][5].amount", u, 5, 0xf9b1, 7));
        f = _more(f, F("shieldRecords[U][5].blockNumber", u, 5, 0xf9b2, 5));
        f = _more(f, F("shieldRecords[U][5].payerUA", u, 5, 0xf9b3, 32));
        f = _more(f, F("entrySecondAuditor[V]", v, 0, u, 32));
        f = _more(f, F("entrySecondAuditorMeta[V]", v, 0, 0xf9b4, 32));
        f = _more(f, F("entrySecondAuditorPayId[V]", v, 0, 0xf9b5, 32));
        f = _more(f, F("secondAuditorEntries[U].length", u, 0, 2, 32));
        f = _more(f, F("secondAuditorRecords[V]", v, 0, 817, 32));
        f = _more(f, F("secondAuditorPtrs[V]", v, 0, a, 20));
        f = _more(f, F("secondAuditorPtrs[V].termsVersion", v, 0, 0xf9b8, 2));
        f = _more(f, F("secondAuditorPtrs[V].minAmtVersion", v, 0, 0xf9b9, 2));
        f = _more(f, F("secondAuditorPtrs[V].feeFloorsVersion", v, 0, 0xf9ba, 2));
        f = _more(f, F("secondAuditorMemos[V]", v, 0, 57, 32));
        f = _more(f, F("secondAuditorTaxRecords[V].envelopes", v, 0, b, 20));
        f = _more(f, F("secondAuditorTaxRecords[V].taxClass", v, 0, 0xfd, 1));
        f = _more(f, F("secondAuditorTaxRecords[V].flags", v, 0, 0xfe, 1));
        f = _more(f, F("secondAuditorTaxRecords[V].payId", v, 0, 0xf9bb, 32));
        _ns(address(p), "zether", "scaas.zether", f);
        // zether-pool L2 Task 4 (ZAP-0004): `scaas.zether.pool`, every field
        f = new F[](45);
        f[0] = F("poolOn", 0, 0, 1, 1);
        f[1] = F("ragequitMode", 0, 0, 0x11, 1);
        f[2] = F("auditorLink", 0, 0, 1, 1);
        f[3] = F("associationMode", 0, 0, 0x12, 1);
        f[4] = F("depositProofSystem", 0, 0, 0x13, 1);
        f[5] = F("aspUA", 0, 0, u, 32);
        f[6] = F("denominations.length", 0, 0, 3, 32);
        f[7] = F("poolId", 0, 0, 0x14, 32);
        f[8] = F("sinkKey", 0, 0, 128, 32);
        f[9] = F("nextIndex", 0, 0, 0x15, 8);
        f[10] = F("rootCount", 0, 0, 0x16, 8);
        f[11] = F("spendCount", 0, 0, 0x17, 8);
        f[12] = F("deliveryCount", 0, 0, 0x18, 8);
        f[13] = F("frontier[0]", 0, 0, 0x19, 32);
        f[14] = F("frontier[31]", 0, 0, 0x1a, 32);
        f[15] = F("roots[0]", 0, 0, 0x1b, 32);
        f[16] = F("roots[29]", 0, 0, 0x1c, 32);
        f[17] = F("leaves[U]", u, 0, 0x1d, 32);
        f[18] = F("nullifiers[V]", v, 0, 0x1e, 32);
        f[19] = F("withdrawMemos[V]", v, 0, 0x1f, 32);
        f[20] = F("spends[U]", u, 0, 0x20, 32);
        f[21] = F("deposits[V].depositor", v, 0, u, 32);
        f[22] = F("deposits[V].ref", v, 0, 0x21, 32);
        f[23] = F("deposits[V].leafIndex", v, 0, 0x22, 4);
        f[24] = F("deposits[V].depositIndex", v, 0, 0x23, 4);
        f[25] = F("deposits[V].source", v, 0, 2, 1);
        f[26] = F("deposits[V].excluded", v, 0, 1, 1);
        f[27] = F("depositLabels.length", 0, 0, 2, 32);
        f[28] = F("poolNonce[U]", u, 0, 0x24, 8);
        f[29] = F("deliveries[U].leafIndex", u, 0, 0x25, 4);
        f[30] = F("deliveries[U].pointer", u, 0, a, 20);
        f[31] = F("assocFrontier[0]", 0, 0, 0x26, 32);
        f[32] = F("assocFrontier[31]", 0, 0, 0x27, 32);
        f[33] = F("assocRoots[0]", 0, 0, 0x28, 32);
        f[34] = F("assocRoots[29]", 0, 0, 0x29, 32);
        f[35] = F("assocEpoch", 0, 0, 0x2a, 4);
        f[36] = F("assocWindow", 0, 0, 0x2b, 4);
        f[37] = F("aspSeq", 0, 0, 0x2c, 8);
        f[38] = F("aspRoots[0]", 0, 0, 0x2d, 32);
        f[39] = F("aspRoots[29]", 0, 0, 0x2e, 32);
        f[40] = F("auditorLinks[V].pointer", v, 0, b, 20);
        f[41] = F("auditorLinks[V].keyEpoch", v, 0, 0x2f, 4);
        f[42] = F("poolCredits[V].pointer", v, 0, a, 20);
        f[43] = F("poolCredits[V].keyEpoch", v, 0, 0x30, 4);
        f[44] = F("poolCredits[V].record", v, 0, 640, 32);
        f = _more(f, F("deposits[V].sendCounter", v, 0, 0x3132333435363738, 8));
        f = _more(f, F("poolTaxCredits[V].pointer", v, 0, b, 20));
        f = _more(f, F("poolTaxCredits[V].keyEpoch", v, 0, 0x33, 4));
        f = _more(f, F("poolTaxRecords[V].taxClass", v, 0, 0x34, 1));
        f = _more(f, F("poolTaxRecords[V].flags", v, 0, 0x35, 1));
        f = _more(f, F("poolTaxRecords[V].envelopes", v, 0, a, 20));
        f = _more(f, F("poolTaxRecords[V].payee", v, 0, u, 32));
        f = _more(f, F("poolTaxRecords[V].taxAccount", v, 0, v, 32));
        f = _more(f, F("poolTaxRecords[V].feePayee", v, 0, 0x36, 32));
        f = _more(f, F("poolTaxRecords[V].payId", v, 0, 0x37, 32));
        f = _more(f, F("poolTaxRecords[V].splitMemo", v, 0, 0x38, 24));
        // payment from state (PFS-0011, PFS-0023): appended, and free bytes
        f = _more(f, F("deposits[V].excludeRef", v, 0, 0x43, 32));
        f = _more(f, F("poolTaxRecords[V].termsVersion", v, 0, 0x39, 2));
        f = _more(f, F("poolTaxRecords[V].minAmtVersion", v, 0, 0x3a, 2));
        f = _more(f, F("poolTaxRecords[V].feeFloorsVersion", v, 0, 0x3b, 2));
        f = _more(f, F("poolCreditsSecondAuditor[V].pointer", v, 0, b, 20));
        f = _more(f, F("poolCreditsSecondAuditor[V].keyEpoch", v, 0, 0x44, 4));
        f = _more(f, F("poolCreditsSecondAuditor[V].record", v, 0, 768, 32));
        f = _more(f, F("poolTaxCreditsSecondAuditor[V].pointer", v, 0, a, 20));
        f = _more(f, F("poolTaxCreditsSecondAuditor[V].keyEpoch", v, 0, 0x45, 4));
        f = _more(f, F("poolTaxRecordsSecondAuditor[V].taxClass", v, 0, 0x46, 1));
        f = _more(f, F("poolTaxRecordsSecondAuditor[V].flags", v, 0, 0x47, 1));
        f = _more(f, F("poolTaxRecordsSecondAuditor[V].envelopes", v, 0, b, 20));
        f = _more(f, F("poolTaxRecordsSecondAuditor[V].payId", v, 0, 0x48, 32));
        _ns(address(p), "zetherPool", "scaas.zether.pool", f);
        AdminProbe ap = new AdminProbe();
        ap.poke();
        f = new F[](3);
        f[0] = F("admin", 0, 0, u, 32);
        f[1] = F("pendingAdmin", 0, 0, v, 32);
        f[2] = F("adminGeneration", 0, 0, 0x12345678, 4);
        _ns(address(ap), "admin", "scaas.admin", f);
    }

    /// Plan T83: `scaas.pay.records` (`payRecords` in the pin): the root is ERC-7201 of its id and `PAY_RECORDS_SLOT`;
    /// `records[V]`'s length at `keccak256(V ‖ root + slot)`; record `index` from `keccak256(that slot) + 2·index + inner`,
    /// the value at `bytes` of the word, `widths` bytes wide.
    function _payRecordsPinned(address p) internal view {
        string memory pin = vm.readFile("./test/v2/layout/namespaces.json");
        assertEq(pin.readString(".payRecords.id"), "scaas.pay.records");
        bytes32 root = keccak256(abi.encode(uint256(keccak256("scaas.pay.records")) - 1)) & ~bytes32(uint256(0xff));
        assertEq(pin.readBytes32(".payRecords.root"), root, "payRecords root");
        assertEq(MtxPipelineLib.PAY_RECORDS_SLOT, root, "PAY_RECORDS_SLOT");
        string[] memory labels = pin.readStringArray(".payRecords.labels");
        uint256[7] memory want = [
            uint256(2),
            uint256(NamespaceProbeIds.U),
            type(uint192).max - 1,
            0x0b,
            uint256(NamespaceProbeIds.V),
            0x0c,
            type(uint64).max - 1
        ];
        uint256[7] memory width = [uint256(32), 32, 24, 8, 32, 24, 8];
        assertEq(labels.length, 7, "payRecords rows");
        for (uint256 i; i < 7; ++i) {
            assertEq(pin.readUintArray(".payRecords.widths")[i], width[i], labels[i]);
            assertEq(_payRecordAt(p, pin, uint256(root), i, width[i]), want[i], labels[i]);
        }
    }

    /// Row `i` of `payRecords`: the word at its slot (`length`: the length slot; `array`: the record's), shifted to `bytes`.
    function _payRecordAt(address p, string memory pin, uint256 root, uint256 i, uint256 width)
        internal
        view
        returns (uint256)
    {
        uint256 len =
            uint256(keccak256(abi.encode(NamespaceProbeIds.V, root + pin.readUintArray(".payRecords.slots")[i])));
        uint256 s = keccak256(bytes(pin.readStringArray(".payRecords.encodings")[i])) == keccak256("length")
            ? len
            : uint256(keccak256(abi.encode(len))) + 2 * pin.readUintArray(".payRecords.index")[i]
                + pin.readUintArray(".payRecords.inner")[i];
        uint256 mask = width == 32 ? type(uint256).max : (uint256(1) << (8 * width)) - 1;
        return (uint256(vm.load(p, bytes32(s))) >> (8 * pin.readUintArray(".payRecords.bytes")[i])) & mask;
    }

    /// ZAP-0056 / ZAP-0054: `uaStore` in the pin, the rows of the registry's `UAStore.Layout` a client reads as words: each one
    /// written through `UAStore.layout()`, then read where the row says it is.
    function test_uaStoreSlotsArePinned() public {
        UAStoreRowsProbe p = new UAStoreRowsProbe();
        p.poke();
        string memory pin = vm.readFile("./test/v2/layout/namespaces.json");
        assertEq(pin.readString(".uaStore.id"), "UAStore.Layout");
        assertEq(pin.readBytes32(".uaStore.root"), bytes32(0), "the registry's first slot");
        string[] memory labels = pin.readStringArray(".uaStore.labels");
        uint8[19] memory want =
            [0x71, 0x72, 0x73, 0x74, 2, 0x76, 0x77, 2, 0x79, 0x7a, 2, 0x7c, 2, 0x7e, 0x7f, 0x80, 0x81, 0x82, 0x83];
        assertEq(labels.length, want.length, "uaStore rows");
        for (uint256 i; i < want.length; ++i) {
            assertEq(_uaStoreAt(address(p), pin, i), want[i], labels[i]);
        }
    }

    /// Row `i` of `uaStore`: the word its keys, index and inner slot lead to, shifted to `bytes`, `widths` bytes wide.
    function _uaStoreAt(address p, string memory pin, uint256 i) internal view returns (uint256) {
        uint256 keys = pin.readUintArray(".uaStore.keys")[i];
        uint256 s = uint256(keccak256(abi.encode(NamespaceProbeIds.U, pin.readUintArray(".uaStore.slots")[i])));
        if (keys > 1) s = uint256(keccak256(abi.encode(uint256(1), s)));
        if (keys == 3) s = uint256(keccak256(abi.encode(uint256(7), s)));
        if (keys == 4) s = uint256(keccak256(abi.encode(address(uint160(uint256(NamespaceProbeIds.V))), s)));
        if (keccak256(bytes(pin.readStringArray(".uaStore.encodings")[i])) == keccak256("array")) {
            s = uint256(keccak256(abi.encode(s))) + pin.readUintArray(".uaStore.stride")[i]
                * pin.readUintArray(".uaStore.index")[i];
        }
        uint256 width = pin.readUintArray(".uaStore.widths")[i];
        uint256 word = uint256(vm.load(p, bytes32(s + pin.readUintArray(".uaStore.inner")[i])));
        return (word >> (8 * pin.readUintArray(".uaStore.bytes")[i])) & (type(uint256).max >> (256 - 8 * width));
    }

    /// Group 3l (wrap limits spec §5, R26): `scaas.wraplimit` at the probe's keys (leg 1, `U`).
    function _wrapLimitPinned(address p, uint256 u) internal {
        string[16] memory cfg = [
            "wrapShortPerUser",
            "wrapShortTokenWide",
            "wrapShortPeriodMin",
            "wrapLongPerUser",
            "wrapLongTokenWide",
            "wrapLongPeriodMin",
            "unitExp",
            "decayDays",
            "unwrapShortPerUser",
            "unwrapShortTokenWide",
            "unwrapShortPeriodMin",
            "unwrapLongPerUser",
            "unwrapLongTokenWide",
            "unwrapLongPeriodMin",
            "unitExpCopy",
            "decayDaysCopy"
        ];
        uint8[8] memory cw = [3, 8, 3, 3, 8, 3, 1, 2];
        string[8] memory tot = [
            "[0].shortStart",
            "[0].shortUsed",
            "[0].longStart",
            "[0].longUsed",
            "[1].shortStart",
            "[1].shortUsed",
            "[1].longStart",
            "[1].longUsed"
        ];
        uint8[4] memory tw = [3, 8, 3, 8];
        F[] memory f = new F[](29);
        for (uint256 i; i < 16; ++i) {
            uint256 v = i % 8 == 6 ? 0x07 + 8 * (i / 8) : 0x101 + i;
            f[i] = F(string.concat("config[1].", cfg[i]), 1, 0, v, cw[i % 8]);
        }
        for (uint256 i; i < 8; ++i) {
            f[16 + i] = F(string.concat("total[1]", tot[i]), 1, 0, 0x111 + i, tw[i % 4]);
        }
        f[24] = F("quota[U][1]", u, 1, 0x119, 32);
        f[25] = F("member[U]", u, 0, 3, 1);
        f[26] = F("pendingCommit", 0, 0, 0x11a, 32);
        f[27] = F("pendingEta", 0, 0, 0x11b, 8);
        f[28] = F("pendingGeneration", 0, 0, 0x11c, 4);
        _ns(p, "wrapLimit", "scaas.wraplimit", f);
    }

    /// The taxed confidential payment's fields of `scaas.regulated` (PTX-0005 to PTX-0008), appended: +0..+7 unmoved.
    function _confTaxPinned(F[] memory f, uint256 u) internal pure returns (F[] memory) {
        f = _more(f, F("taxClasses[3].terms.mode", 3, 0, 0x21, 1));
        f = _more(f, F("taxClasses[3].terms.taxRateLo", 3, 0, 0x22, 4));
        f = _more(f, F("taxClasses[3].terms.taxFloor", 3, 0, 0x23, 8));
        f = _more(f, F("taxClasses[3].terms.taxRateHi", 3, 0, 0x24, 4));
        f = _more(f, F("taxClasses[3].terms.taxCap", 3, 0, 0x25, 8));
        f = _more(f, F("taxClasses[3].pending.mode", 3, 0, 0x26, 1));
        f = _more(f, F("taxClasses[3].pending.taxRateLo", 3, 0, 0x27, 4));
        f = _more(f, F("taxClasses[3].pending.taxFloor", 3, 0, 0x28, 8));
        f = _more(f, F("taxClasses[3].pending.taxRateHi", 3, 0, 0x29, 4));
        f = _more(f, F("taxClasses[3].pending.taxCap", 3, 0, 0x2a, 8));
        f = _more(f, F("taxClasses[3].eta", 3, 0, 0x2b, 8));
        f = _more(f, F("taxClasses[3].retiresAt", 3, 0, 0x2c, 8));
        f = _more(f, F("usedTaxClasses", 0, 0, 0x2d, 4));
        f = _more(f, F("minAmt", 0, 0, 0x2e, 8));
        f = _more(f, F("pendingMinAmt", 0, 0, 0x2f, 8));
        f = _more(f, F("minAmtEta", 0, 0, 0x30, 8));
        f = _more(f, F("feeRateLo", 0, 0, 0x31, 4));
        f = _more(f, F("feeFloor", 0, 0, 0x32, 8));
        f = _more(f, F("pendingFeeRateLo", 0, 0, 0x33, 4));
        f = _more(f, F("pendingFeeFloor", 0, 0, 0x34, 8));
        f = _more(f, F("feeFloorsEta", 0, 0, 0x35, 8));
        f = _more(f, F("defaultTaxAccount", 0, 0, 0x36, 32));
        f = _more(f, F("taxAccounts[A]", u, 0, 0x37, 32));
        return f;
    }

    /// PFS-0010, PFS-0013, PFS-0014, PFS-0020, PFS-0023: free bytes and appended words, no row above moved.
    function _fromStatePinned(F[] memory f, uint256 u) internal pure returns (F[] memory) {
        f = _more(f, F("pauseAct", 0, 0, 0x40, 1));
        f = _more(f, F("pauseRef", 0, 0, 0x41, 32));
        f = _more(f, F("operatorRefs[A]", u, 0, 0x42, 32));
        f = _more(f, F("freezes[A].refAct", u, 0, 0x3e, 1));
        f = _more(f, F("freezes[A].ref", u, 0, 0x3f, 32));
        f = _more(f, F("orders[A].orderId", u, 0, 0x38, 32));
        f = _more(f, F("orders[A].documentHash", u, 0, 0x39, 32));
        f = _more(f, F("orders[A].reasonRef", u, 0, 0x3a, 32));
        f = _more(f, F("taxRate.version", 0, 0, 0x3b, 2));
        f = _more(f, F("taxClasses[3].version", 3, 0, 0x3c, 2));
        f = _more(f, F("minAmtVersion", 0, 0, 0x3d, 2));
        f = _more(f, F("feeFloorsVersion", 0, 0, 0x3e, 2));
        f = _more(f, F("taxClassRows[3][5].mode", 3, 5, 0x3f, 1));
        f = _more(f, F("taxClassRows[3][5].taxRateLo", 3, 5, 0x40, 4));
        f = _more(f, F("taxClassRows[3][5].taxFloor", 3, 5, 0x41, 8));
        f = _more(f, F("taxClassRows[3][5].taxRateHi", 3, 5, 0x42, 4));
        f = _more(f, F("taxClassRows[3][5].taxCap", 3, 5, 0x43, 8));
        f = _more(f, F("taxClassRows[3][5].inForceFrom", 3, 5, 0x44, 6));
        f = _more(f, F("minAmtRows[5].minAmt", 5, 0, 0x45, 8));
        f = _more(f, F("minAmtRows[5].inForceFrom", 5, 0, 0x46, 8));
        f = _more(f, F("feeFloorsRows[5].feeRateLo", 5, 0, 0x47, 4));
        f = _more(f, F("feeFloorsRows[5].feeFloor", 5, 0, 0x48, 8));
        f = _more(f, F("feeFloorsRows[5].inForceFrom", 5, 0, 0x49, 8));
        f = _more(f, F("taxRateRows[5].ratePpm", 5, 0, 0x4a, 4));
        f = _more(f, F("taxRateRows[5].inForceFrom", 5, 0, 0x4b, 8));
        return f;
    }

    function _more(F[] memory f, F memory x) internal pure returns (F[] memory g) {
        g = new F[](f.length + 1);
        for (uint256 i; i < f.length; ++i) {
            g[i] = f[i];
        }
        g[f.length] = x;
    }

    /// The root, then each field at `keccak(k2, keccak(k1, root + slot)) + inner`, byte `bytes` (no key: `root + slot`);
    /// where the namespace has `encodings` (plan T19c), a `mapping` member's key `k2` applies after `inner` and a `bytes`
    /// field is checked as solc stores it (`_bytesAt`), and each `widths` entry equals the test's width.
    function _ns(address p, string memory key, string memory id, F[] memory f) internal view {
        string memory pin = vm.readFile("./test/v2/layout/namespaces.json");
        string memory k = string.concat(".", key);
        assertEq(pin.readString(string.concat(k, ".id")), id, key);
        bytes32 root = keccak256(abi.encode(uint256(keccak256(bytes(id))) - 1)) & ~bytes32(uint256(0xff));
        assertEq(pin.readBytes32(string.concat(k, ".root")), root, id);
        {
            string[] memory labels = pin.readStringArray(string.concat(k, ".labels"));
            assertEq(labels.length, f.length, id);
            for (uint256 i; i < f.length; ++i) {
                assertEq(labels[i], f[i].label, id);
            }
        }
        Pin memory q;
        q.slots = pin.readUintArray(string.concat(k, ".slots"));
        q.inner = pin.readUintArray(string.concat(k, ".inner"));
        q.at = pin.readUintArray(string.concat(k, ".bytes"));
        q.enc = new string[](f.length);
        q.ver = vm.keyExistsJson(pin, string.concat(k, ".keyVersions"))
            ? pin.readUintArray(string.concat(k, ".keyVersions"))
            : new uint256[](f.length);
        q.last = vm.keyExistsJson(pin, string.concat(k, ".lastKeys"))
            ? pin.readUintArray(string.concat(k, ".lastKeys"))
            : new uint256[](f.length);
        assertEq(q.ver.length, f.length, id);
        assertEq(q.last.length, f.length, id);
        if (vm.keyExistsJson(pin, string.concat(k, ".encodings"))) {
            q.enc = pin.readStringArray(string.concat(k, ".encodings"));
            uint256[] memory widths = pin.readUintArray(string.concat(k, ".widths"));
            assertEq(q.enc.length, f.length, id);
            assertEq(widths.length, f.length, id);
            for (uint256 i; i < f.length; ++i) {
                assertEq(widths[i], f[i].width, string.concat(id, " ", f[i].label));
            }
        }
        for (uint256 i; i < f.length; ++i) {
            _field(p, uint256(root), q, i, f[i], id);
        }
    }

    struct Pin {
        uint256[] slots;
        uint256[] inner;
        uint256[] at;
        string[] enc;
        uint256[] ver; // group 3g: `keyVersions`, the version key hashed after the first key (0 = none)
        uint256[] last; // PFS-0009: `lastKeys`, a fourth key, hashed after `k2` (0 = none)
    }

    function _field(address p, uint256 root, Pin memory q, uint256 i, F memory f, string memory id) internal view {
        string memory what = string.concat(id, " ", f.label);
        bool member = keccak256(bytes(q.enc[i])) == keccak256("mapping");
        uint256 s = root + q.slots[i];
        if (f.k1 != 0 || f.k2 != 0) s = uint256(keccak256(abi.encode(f.k1, s)));
        if (q.ver[i] != 0) s = uint256(keccak256(abi.encode(q.ver[i], s)));
        if (f.k2 != 0 && !member) s = uint256(keccak256(abi.encode(f.k2, s)));
        if (q.last[i] != 0) s = uint256(keccak256(abi.encode(q.last[i], s)));
        s += q.inner[i];
        if (member) s = uint256(keccak256(abi.encode(f.k2, s)));
        uint256 word = uint256(vm.load(p, bytes32(s)));
        if (keccak256(bytes(q.enc[i])) == keccak256("bytes")) return _bytesAt(p, s, word, f.value, what);
        uint256 mask = f.width == 32 ? type(uint256).max : (uint256(1) << (8 * f.width)) - 1;
        assertEq((word >> (8 * q.at[i])) & mask, f.value, what);
    }

    /// solc's `bytes` in storage: `len < 32` in one word (data, low byte `2·len`); else the word `2·len + 1` and the data
    /// from `keccak256(slot)`, the last word's tail ignored. The data is `NamespaceProbeIds.blob(len)`.
    function _bytesAt(address p, uint256 s, uint256 word, uint256 len, string memory what) internal view {
        bytes memory d = NamespaceProbeIds.blob(len);
        if (len < 32) {
            assertEq(word, uint256(bytes32(d)) | (2 * len), what);
            return;
        }
        assertEq(word, 2 * len + 1, what);
        uint256 data = uint256(keccak256(abi.encode(s)));
        for (uint256 j; 32 * j < len; ++j) {
            uint256 got = uint256(vm.load(p, bytes32(data + j)));
            uint256 want = uint256(keccak256(abi.encode(len, j)));
            uint256 tail = 32 * (j + 1) > len ? 8 * (32 * (j + 1) - len) : 0;
            assertEq(got >> tail, want >> tail, what);
        }
    }

    /// Thứ indexer thật sự đọc (ERC-7201 `scaas.underlying`): chân i ở `keccak256(i ‖ NS)`: `token`, `+ 1` `num ‖ den`,
    /// `+ 2` `reserve`; `legCount` là byte thấp của `NS + 3`.
    /// PQP-0004: the pool's namespace is ERC-7201 of `scaas.pqz.pool`, the store's constant
    function test_namespaceSlotIsPinned() public pure {
        bytes32 root = keccak256(abi.encode(uint256(keccak256("scaas.pqz.pool")) - 1)) & ~bytes32(uint256(0xff));
        assertEq(PqzPoolStore.SLOT, root);
    }

    /// PQP-0004, PQP-0009: every field of `scaas.pqz.pool` at its pinned slot, inner slot, byte and width (the JSON
    /// row `pqzPool`), read with `vm.load` after a write through `PqzPoolStore.layout()`
    function test_layoutIsPinned() public {
        PqzPoolProbe p = new PqzPoolProbe();
        p.poke();
        uint256 u = uint256(NamespaceProbeIds.U);
        F[] memory f = new F[](83);
        f[0] = F("notes.nextIndex", 0, 0, 0x51, 8);
        f[1] = F("notes.reservedLeaves", 0, 0, 0x52, 8);
        f[2] = F("notes.rootCount", 0, 0, 0x53, 8);
        f[3] = F("notes.frontier[0].w0", 0, 0, 0x54, 32);
        f[4] = F("notes.frontier[31].w1", 0, 0, 0x55, 32);
        f[5] = F("notes.roots[0].w0", 0, 0, 0x56, 32);
        f[6] = F("notes.roots[29].w1", 0, 0, 0x57, 32);
        f[7] = F("notes.leaves[7].w1", 7, 0, 0x58, 32);
        f[8] = F("depositCount", 0, 0, 0x59, 8);
        f[9] = F("deliveryCount", 0, 0, 0x5a, 8);
        f[10] = F("assocEpoch", 0, 0, 0x5b, 8);
        f[11] = F("aspSeq", 0, 0, 0x5c, 8);
        f[12] = F("deposits[7].depositor", 7, 0, u, 32);
        f[13] = F("deposits[7].entryRef", 7, 0, 0x61, 32);
        f[14] = F("deposits[7].commitment.w0", 7, 0, 0x62, 32);
        f[15] = F("deposits[7].commitment.w1", 7, 0, 0x63, 32);
        f[16] = F("deposits[7].salt", 7, 0, 0x64, 16);
        f[17] = F("deposits[7].sendCounter", 7, 0, 0x65, 8);
        f[18] = F("deposits[7].keyVersion", 7, 0, 0x66, 8);
        f[19] = F("deposits[7].denomination", 7, 0, 0x67, 8);
        f[20] = F("deposits[7].leafIndex", 7, 0, 0x68, 4);
        f[21] = F("deposits[7].source", 7, 0, 0x2, 1);
        f[22] = F("deposits[7].status", 7, 0, 0x1, 1);
        f[23] = F("deposits[7].excluded", 7, 0, 0x1, 1);
        f[24] = F("depositsOf[U].length", u, 0, 0x3, 32);
        f[25] = F("spends[U].outBlob", u, 0, 0xb0b, 20);
        f[26] = F("spends[U].auditorEpoch", u, 0, 0x71, 4);
        f[27] = F("spends[U].w", u, 0, 0x72, 8);
        f[28] = F("spends[U].salt", u, 0, 0x73, 16);
        f[29] = F("spends[U].fee", u, 0, 0x74, 8);
        f[30] = F("spends[U].changeIndex", u, 0, 0x75, 4);
        f[31] = F("spends[U].kind", u, 0, 0x3, 1);
        f[32] = F("spends[U].vMemo[0]", u, 0, 0x76, 8);
        f[33] = F("spends[U].vMemo[1]", u, 0, 0x77, 8);
        f[34] = F("spends[U].recipient", u, 0, 0x78, 32);
        f[35] = F("spends[U].feeRecipient", u, 0, 0x79, 32);
        f[36] = F("stepA[U].cw.w0", u, 0, 0x81, 32);
        f[37] = F("stepA[U].cw.w1", u, 0, 0x82, 32);
        f[38] = F("stepA[U].recipient", u, 0, 0x83, 32);
        f[39] = F("stepA[U].wMemo", u, 0, 0x84, 8);
        f[40] = F("stepA[U].feeB", u, 0, 0x85, 8);
        f[41] = F("stepA[U].auditorEpoch", u, 0, 0x86, 4);
        f[42] = F("stepA[U].consumed", u, 0, 0x1, 1);
        f[43] = F("completedDeposit.length", 0, 0, 0x2, 32);
        f[44] = F("spendKey.length", 0, 0, 0x1, 32);
        f[45] = F("spendEvent.length", 0, 0, 0x4, 32);
        f[46] = F("deliveries[7].leafIndex", 7, 0, 0x91, 4);
        f[47] = F("deliveries[7].depositNo", 7, 0, 0x92, 8);
        f[48] = F("deliveries[7].pointer", 7, 0, 0xc0c, 20);
        f[49] = F("links[U].linkCommit.w0", u, 0, 0xa1, 32);
        f[50] = F("links[U].linkCommit.w1", u, 0, 0xa2, 32);
        f[51] = F("links[U].blob", u, 0, 0xd0d, 20);
        f[52] = F("links[U].feeL", u, 0, 0xa3, 8);
        f[53] = F("links[U].auditorEpoch", u, 0, 0xa4, 4);
        f[54] = F("links[U].linked", u, 0, 0x1, 1);
        f[55] = F("links[U].keyVersion", u, 0, 0xa5, 8);
        f[56] = F("assoc.nextIndex", 0, 0, 0xb1, 8);
        f[57] = F("assoc.frontier[0].w0", 0, 0, 0xb2, 32);
        f[58] = F("assoc.roots[0].w0", 0, 0, 0xb3, 32);
        f[59] = F("assoc.leaves[7].w0", 7, 0, 0xb4, 32);
        f[60] = F("assocNodes[3][5].w1", 3, 5, 0xb5, 32);
        f[61] = F("aspRoots[0].w0", 0, 0, 0xb6, 32);
        f[62] = F("aspRoots[29].w1", 0, 0, 0xb7, 32);
        f[63] = F("pi[0]", 0, 0, 0xc1, 8);
        f[64] = F("pi[5]", 0, 0, 0xc2, 8);
        // pqz-pool L2 Task 6 (PQP-0001, PQP-0002): the field as created and the resolved answer, appended
        f[65] = F("config.mode", 0, 0, 0x1, 1);
        f[66] = F("config.associationMode", 0, 0, 0x2, 1);
        f[67] = F("config.aspUA", 0, 0, u, 32);
        f[68] = F("config.auditorLink", 0, 0, 0x1, 1);
        f[69] = F("config.denominations.length", 0, 0, 0x2, 32);
        f[70] = F("config.maxFee", 0, 0, 0xd3, 8);
        f[71] = F("on", 0, 0, 0x1, 1);
        // pqz-pool L2 Task 7 (PQP-0003, PQP-0005): what `initialize` fixes on a pool token, appended
        f[72] = F("sinkPointer", 0, 0, 0xe1, 20);
        f[73] = F("withdrawForm", 0, 0, 0x2, 1);
        f[74] = F("assocStep", 0, 0, 0x1, 1);
        f[75] = F("psid", 0, 0, 0xe2, 32);
        // pqz-pool L2 Task 10 (PQP-0005): the sink records, appended
        f[76] = F("sinkCredit[7].blob", 7, 0, 0xe3, 20);
        f[77] = F("sinkCredit[7].uOff", 7, 0, 0xe4, 2);
        f[78] = F("sinkCredit[7].vOff", 7, 0, 0xe5, 2);
        f[79] = F("sinkCredit[7].consumed", 7, 0, 0x1, 1);
        // the three bytes between `mode` and `associationMode` (review B-5), appended
        f[80] = F("config.hashMatrix", 0, 0, 0xe6, 1);
        f[81] = F("config.hashKind", 0, 0, 0xe7, 1);
        f[82] = F("config.ragequitMode", 0, 0, 0xe8, 1);
        // payment from state (PFS-0023, PFS-0031): appended, and free bytes
        f = _more(f, F("deposits[7].excludeRef", 7, 0, 0x44, 32));
        f = _more(f, F("links[U].pqzVerifierEpoch", u, 0, 0xa6, 4));
        f = _more(f, F("links[U].proofHash", u, 0, 0xa7, 32));
        // CTR-PQZ-0083: a new slot at the end of each record
        f = _more(f, F("deposits[7].proofHash", 7, 0, 0x45, 32));
        f = _more(f, F("spends[U].proofHash", u, 0, 0x46, 32));
        f = _more(f, F("stepA[U].proofHash", u, 0, 0x47, 32));
        // SAU-0033: the step-A records made with a second auditor, appended
        f = _more(f, F("stepASecondAuditor[U].cw.w0", u, 0, 0xf1, 32));
        f = _more(f, F("stepASecondAuditor[U].cw.w1", u, 0, 0xf2, 32));
        f = _more(f, F("stepASecondAuditor[U].recipient", u, 0, 0xf3, 32));
        f = _more(f, F("stepASecondAuditor[U].wMemo", u, 0, 0xf4, 8));
        f = _more(f, F("stepASecondAuditor[U].feeB", u, 0, 0xf5, 8));
        f = _more(f, F("stepASecondAuditor[U].auditorEpoch", u, 0, 0xf6, 4));
        f = _more(f, F("stepASecondAuditor[U].consumed", u, 0, 0x1, 1));
        f = _more(f, F("stepASecondAuditor[U].proofHash", u, 0, 0xf7, 32));
        f = _more(f, F("stepASecondAuditor[U].secondAuditorUA", u, 0, 0xf8, 32));
        f = _more(f, F("stepASecondAuditor[U].entryRef", u, 0, 0xf9, 32));
        _ns(address(p), "pqzPool", "scaas.pqz.pool", f);
    }

    function test_reserveSlotIsWhereIndexersReadIt() public {
        MockERC20 u = new MockERC20("U", "U", 6);
        WrappedToken t = _single(address(u), 6, 3, 7, _fixedRate());
        u.mint(address(this), 1_000);
        u.approve(address(t), 1_000);
        t.wrap(1_000);
        bytes32 NS = 0x38d6f7edefffa65376a58a6aced8a2c86698d3a0b5d15a785f69ed89d0cd1000;
        bytes32 leg0 = keccak256(abi.encode(uint256(0), NS));
        // the reserve holds `used` = ceil(floor(1000*3/7)*7/3) = 999 (CTR-TOK-0004 Change, owner 2026-12-04)
        assertEq(uint256(vm.load(address(t), bytes32(uint256(leg0) + 2))), 999);
        uint256 b = uint256(vm.load(address(t), bytes32(uint256(leg0) + 1)));
        assertEq(b & type(uint96).max, 3);
        assertEq(b >> 96, 7);
        assertEq(address(uint160(uint256(vm.load(address(t), leg0)))), address(u));
        assertEq(uint256(vm.load(address(t), bytes32(uint256(NS) + 3))) & 0xff, 1); // legCount
        assertEq(vm.load(address(t), bytes32(uint256(5))), bytes32(0)); // the linear layout ends at slot 4
    }
}
