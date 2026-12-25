// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! A token's tax terms in force, by its views at one block of one endpoint (PTX-0003, PTX-0005 to PTX-0008): each view folds a
//! matured pending change itself, so what it answers as the value is the value in force at that block. UNAUDITED.
use crate::line::{malformed, view_at, At};
use alloy::primitives::Address;
use scaas_rpc::evm::EvmPool;
use scaas_rpc::pool::ReadError;
use scaas_ua::tax::{TaxClass, TaxWords};

mod abi {
    alloy::sol! {
        struct TaxTerms { uint8 mode; uint32 taxRateLo; uint64 taxFloor; uint32 taxRateHi; uint64 taxCap; }
        struct ConfTaxClass { uint8 taxClass; TaxTerms terms; TaxTerms pending; uint64 eta; uint64 retiresAt; }
        function confTaxClasses() external view returns (ConfTaxClass[] memory);
        function confMinAmt() external view returns (uint64 minAmt, uint64 pendingMinAmt, uint64 eta);
        function confFeeFloors() external view returns (uint32 feeRateLo, uint64 feeFloor, uint32 pendingFeeRateLo, uint64 pendingFeeFloor, uint64 eta);
        function taxAccountOf(bytes32 seller) external view returns (bytes32);
        function shieldScale() external view returns (uint256);
    }
}
pub(crate) use abi::*;

/// The most classes a token has (`ConfTaxLib.MAX_TAX_CLASSES`).
const MAX_CLASSES: usize = 16;

/// The words in force of every class of `token`, a retired one named as retired.
pub(crate) async fn classes(
    pool: &EvmPool,
    at: &At,
    token: Address,
) -> Result<Vec<TaxClass>, ReadError> {
    let now = pool.timestamp_at(at).await?;
    let all = view_at(pool, at, token, confTaxClassesCall {}).await?;
    let mut ids: Vec<u8> = all.iter().map(|c| c.taxClass).collect();
    ids.sort_unstable();
    ids.dedup();
    if all.len() > MAX_CLASSES || ids.len() != all.len() {
        return Err(malformed(at, "a class list no token answers"));
    }
    Ok(all
        .iter()
        .map(|c| TaxClass {
            id: c.taxClass,
            retired: c.retiresAt != 0 && now >= c.retiresAt,
            words: TaxWords {
                rate_lo: c.terms.taxRateLo,
                floor: c.terms.taxFloor,
                rate_hi: c.terms.taxRateHi,
                cap: c.terms.taxCap,
            },
        })
        .collect())
}
