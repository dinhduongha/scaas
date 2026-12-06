// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {PoseidonBls} from "./PoseidonBls.sol";

/// @title The Zether pool's constants (anonymity contract spec ZAP-5, ZAP-6, ZAP-24, §5). UNAUDITED.
library ZetherPoolTypes {
    /// The BLS12-381 group order: every pool word is a field element below it (`NotAField`).
    uint256 internal constant R = PoseidonBls.R;
    /// §5: the pool signatures' purpose in `registry.requireAuthorized`.
    bytes32 internal constant PURPOSE_ZETHER_POOL = keccak256("scaas.ua.purpose.zether-pool.v1");
    /// ZAP-5: `H_pool`'s DST, suite `BLS12381G1_XMD:SHA-256_SSWU_RO_`.
    bytes internal constant SINK_DST = "SCAAS-ZETHER-POOL-SINK-V1_BLS12381G1_XMD:SHA-256_SSWU_RO_";
    bytes32 internal constant POOL_ID_TAG = keccak256("SCAAS-ZETHER-POOL-ID-V1"); // ZAP-6
    bytes32 internal constant LABEL_TAG = keccak256("SCAAS-ZETHER-POOL-LABEL-V1"); // ZAP-24
    /// ZAP-10: a deposit's source.
    uint8 internal constant SOURCE_HIDDEN = 1;
    uint8 internal constant SOURCE_PUBLIC = 2;
}
