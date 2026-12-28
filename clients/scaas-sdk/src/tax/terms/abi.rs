// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The views of a token's tax terms (`IRegulatedToken`), in a file of their own: the test worlds of the SDK and of the CLI answer by
//! this one, so that no world has a struct of its own.
alloy::sol! {
    struct TaxTerms { uint8 mode; uint32 taxRateLo; uint64 taxFloor; uint32 taxRateHi; uint64 taxCap; }
    struct ConfTaxClass { uint8 taxClass; TaxTerms terms; TaxTerms pending; uint64 eta; uint64 retiresAt; uint16 version; }
    function confTaxClasses() external view returns (ConfTaxClass[] memory);
    function confMinAmt() external view returns (uint64 minAmt, uint64 pendingMinAmt, uint64 eta, uint16 version);
    function confMinAmtAt(uint16 version) external view returns (uint64 minAmt, uint64 inForceFrom);
    function confTaxClassAt(uint8 taxClass, uint16 version) external view returns (TaxTerms memory terms, uint64 inForceFrom);
    function confFeeFloorsAt(uint16 version) external view returns (uint32 feeRateLo, uint64 feeFloor, uint64 inForceFrom);
    function confFeeFloors() external view returns (uint32 feeRateLo, uint64 feeFloor, uint32 pendingFeeRateLo, uint64 pendingFeeFloor, uint64 eta, uint16 version);
    function taxAccountOf(bytes32 seller) external view returns (bytes32);
    function maxShielded() external view returns (uint256);
    function shieldScale() external view returns (uint256);
}
