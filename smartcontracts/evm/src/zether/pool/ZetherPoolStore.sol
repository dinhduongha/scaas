// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

/// @title The Zether pool's state (ZAP-0004): the ERC-7201 namespace `scaas.zether.pool`, beside `scaas.zether`, every field
///        of the anonymity contract spec §4 in one struct so its layout is pinned once (`test/v2/layout/namespaces.json`,
///        key `zetherPool`). Nothing of it is a UA record. UNAUDITED.
library ZetherPoolStore {
    /// ZAP-0010: a deposit's record, four slots: `depositor`, `ref`, then `leafIndex ‖ depositIndex ‖ source ‖ excluded ‖
    /// sendCounter`, then `excludeRef`.
    struct Deposit {
        bytes32 depositor;
        bytes32 ref; // a hidden deposit's `entryRef`; a public one's `denomination (u64) ‖ salt (bytes16)`
        uint32 leafIndex;
        uint32 depositIndex; // the label's position in `depositLabels` (ZAP-0012)
        uint8 source; // 1 hidden, 2 public
        bool excluded;
        uint64 sendCounter; // a hidden deposit's signed `t.sendCounter` (its label's and `entryRef`'s); 0 on a public one
        bytes32 excludeRef; // the exclusion's reference (PFS-0023)
    }

    /// ZAP-0011: a delivery record, its data by SSTORE2 at `pointer`.
    struct Delivery {
        uint32 leafIndex;
        address pointer;
    }

    /// ZAP-0013: the auditor link of a withdraw, `C_a ‖ D_a ‖ C_cp` (384 B) by SSTORE2.
    struct AuditorLink {
        address pointer;
        uint32 keyEpoch;
    }

    /// ZAP-0013: a hidden-amount withdraw's credit record `R_w` (640 B) under the token's disclosure mode: inline under
    /// BUNDLE (`record`), by SSTORE2 under commit-reveal (`pointer`).
    struct Credit {
        address pointer;
        uint32 keyEpoch;
        bytes record;
    }

    /// ZPX-0012: a taxed withdraw's credit record, 640 B per leg by SSTORE2 on every token. An entry of its own: the reader of
    /// `poolCredits` would take leg 0 for the one credit of a hidden withdraw.
    struct TaxCredit {
        address pointer;
        uint32 keyEpoch;
    }

    /// ZPX-0012: a taxed withdraw's tax record; `flags` are `ZetherTaxLib.FLAG_*`, the envelopes by SSTORE2 at `envelopes`.
    struct TaxRecord {
        uint8 taxClass;
        uint8 flags;
        address envelopes;
        uint16 termsVersion; // PFS-0011, with the two below
        uint16 minAmtVersion;
        uint16 feeFloorsVersion;
        bytes32 payee;
        bytes32 taxAccount;
        bytes32 feePayee;
        bytes32 payId;
        bytes24 splitMemo;
    }

    struct Layout {
        // the resolved configuration (ZAP-0001, ZAP-0002), fixed at `initialize`
        bool poolOn;
        uint8 ragequitMode;
        bool auditorLink;
        uint8 associationMode;
        uint8 depositProofSystem;
        bytes32 aspUA;
        uint64[] denominations;
        // ZAP-0003, ZAP-0005, ZAP-0006
        uint256 poolId;
        bytes sinkKey;
        // the counters written together (one word): the note tree's next index (to 2^32, ZAP-0069), its roots pushed,
        // the spends (ZAP-0008), the deliveries (ZAP-0011)
        uint64 nextIndex;
        uint64 rootCount;
        uint64 spendCount;
        uint64 deliveryCount;
        // ZAP-0007: the note tree
        bytes32[32] frontier;
        bytes32[30] roots;
        mapping(uint256 => bytes32) leaves;
        // ZAP-0008
        mapping(bytes32 => uint256) nullifiers; // kind (8) ‖ changeIndex (32) ‖ w (64) ‖ fee (64) ‖ a ragequit's depositIndex (32), from the low byte
        mapping(bytes32 => bytes32) withdrawMemos;
        mapping(uint256 => bytes32) spends;
        // ZAP-0010, ZAP-0012, ZAP-0018
        mapping(bytes32 => Deposit) deposits;
        bytes32[] depositLabels;
        mapping(bytes32 => uint64) poolNonce;
        // ZAP-0011
        mapping(uint256 => Delivery) deliveries;
        // ZAP-0012, CHAIN_DERIVED: the association tree (next index `depositLabels.length`) and its window, restarted
        // by an exclusion (ZAP-0025): `assocWindow` roots pushed since the last restart, the first at slot 0
        bytes32[32] assocFrontier;
        bytes32[30] assocRoots;
        uint32 assocEpoch;
        uint32 assocWindow;
        // ZAP-0012, NAMED_ASP: the ASP's last 30 roots
        uint64 aspSeq;
        bytes32[30] aspRoots;
        // ZAP-0013
        mapping(bytes32 => AuditorLink) auditorLinks;
        mapping(bytes32 => Credit) poolCredits;
        // ZPX-0012, kinds 10 and 11
        mapping(bytes32 => TaxCredit) poolTaxCredits;
        mapping(bytes32 => TaxRecord) poolTaxRecords;
        // SAU-0038, SAU-0039: the payouts with a second auditor, `R_w2` (768 B); the taxed ones' (leg 0 of 768 B)
        mapping(bytes32 => Credit) poolCreditsSecondAuditor;
        mapping(bytes32 => TaxCredit) poolTaxCreditsSecondAuditor;
        mapping(bytes32 => TaxRecord) poolTaxRecordsSecondAuditor;
    }

    // keccak256(abi.encode(uint256(keccak256("scaas.zether.pool")) - 1)) & ~bytes32(uint256(0xff))
    bytes32 internal constant SLOT = 0x2359bea703a3cad93dca390ef1cea2b340249bc11d213bec74179f02d96dfd00;

    function $() internal pure returns (Layout storage l) {
        assembly ("memory-safe") {
            l.slot := SLOT
        }
    }
}
