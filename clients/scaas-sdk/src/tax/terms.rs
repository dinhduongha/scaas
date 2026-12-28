// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! A token's tax terms in force, by its views at one block of one endpoint (PTX-0003, PTX-0005 to PTX-0008): each view folds a
//! matured pending change itself, so what it answers as the value is the value in force at that block. UNAUDITED.
use super::TaxClassView;
use crate::line::{malformed, view_at, At};
use alloy::primitives::Address;
use scaas_rpc::evm::EvmPool;
use scaas_rpc::pool::ReadError;
use scaas_ua::tax::{pool_least, TaxClass, TaxWords};

mod abi {
    alloy::sol! {
        struct TaxTerms { uint8 mode; uint32 taxRateLo; uint64 taxFloor; uint32 taxRateHi; uint64 taxCap; }
        struct ConfTaxClass { uint8 taxClass; TaxTerms terms; TaxTerms pending; uint64 eta; uint64 retiresAt; }
        function confTaxClasses() external view returns (ConfTaxClass[] memory);
        function confMinAmt() external view returns (uint64 minAmt, uint64 pendingMinAmt, uint64 eta);
        function confFeeFloors() external view returns (uint32 feeRateLo, uint64 feeFloor, uint32 pendingFeeRateLo, uint64 pendingFeeFloor, uint64 eta);
        function taxAccountOf(bytes32 seller) external view returns (bytes32);
        function maxShielded() external view returns (uint256);
        function shieldScale() external view returns (uint256);
    }
}
pub(crate) use abi::*;

/// The most classes a token has (`ConfTaxLib.MAX_TAX_CLASSES`).
const MAX_CLASSES: usize = 16;

/// The mode and the words in force of every class of `token`, a retired one named as retired.
pub(crate) async fn classes(
    pool: &EvmPool,
    at: &At,
    token: Address,
) -> Result<Vec<TaxClassView>, ReadError> {
    Ok(announced(pool, at, token).await?.0)
}

/// [`classes`], and by class the time of the first change announced and not in force yet: its new words' or its retirement's.
pub(crate) async fn announced(
    pool: &EvmPool,
    at: &At,
    token: Address,
) -> Result<(Vec<TaxClassView>, Vec<(u8, u64)>), ReadError> {
    let now = pool.timestamp_at(at).await?;
    let all = view_at(pool, at, token, confTaxClassesCall {}).await?;
    let mut ids: Vec<u8> = all.iter().map(|c| c.taxClass).collect();
    ids.sort_unstable();
    ids.dedup();
    if all.len() > MAX_CLASSES || ids.len() != all.len() {
        return Err(malformed(at, "a class list no token answers"));
    }
    let coming = |c: &ConfTaxClass| {
        let at = [c.eta, c.retiresAt].into_iter().filter(|t| *t > now).min();
        at.map(|t| (c.taxClass, t))
    };
    let coming = all.iter().filter_map(coming).collect();
    let all = all
        .iter()
        .map(|c| TaxClassView {
            id: c.taxClass,
            retired: c.retiresAt != 0 && now >= c.retiresAt,
            mode: Some(c.terms.mode),
            rate_min_ppm: c.terms.taxRateLo,
            floor: c.terms.taxFloor,
            rate_max_ppm: c.terms.taxRateHi,
            cap: c.terms.taxCap,
        })
        .collect();
    Ok((all, coming))
}

/// Whether `min_amt` leaves an outsider at most one net amount of a payment in some live class (PTX-0005): the net and its least
/// tax cannot pass `max_shielded`. A token without a live class is read as one whose tax is 0.
pub(crate) fn collapses(classes: &[TaxClass], min_amt: u64, max_shielded: u64) -> bool {
    let untaxed = TaxWords {
        rate_lo: 0,
        floor: 0,
        rate_hi: 0,
        cap: 0,
    };
    // the second amount above the least one is already out of reach
    let one = |w: &TaxWords| {
        min_amt
            .checked_add(1)
            .is_none_or(|n| pool_least(w, n) > u128::from(max_shielded))
    };
    let mut live = classes.iter().filter(|c| !c.retired).peekable();
    match live.peek() {
        None => one(&untaxed),
        Some(_) => live.any(|c| one(&c.words)),
    }
}
