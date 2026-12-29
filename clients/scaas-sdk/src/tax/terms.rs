// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! A token's tax terms in force, by its views at one block of one endpoint (PTX-0003, PTX-0005 to PTX-0008): each view folds a
//! matured pending change itself, so what it answers as the value is the value in force at that block. The words a landed payment
//! was held to are read by the numbers its record keeps (PFS-0010 to PFS-0012), whatever is in force now. UNAUDITED.
use super::TaxClassView;
#[cfg(any(feature = "pqz", feature = "zether"))]
use super::TaxLanding;
use crate::line::{malformed, view_at, At};
use alloy::primitives::Address;
use scaas_rpc::evm::EvmPool;
use scaas_rpc::pool::ReadError;
#[cfg(feature = "admin")]
use scaas_ua::tax::{pool_least, TaxClass, TaxWords};

mod abi;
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

/// [`classes`], by class the time of the first change announced and not in force yet, its new words' or its retirement's, and the
/// time of the block they were read at.
pub(crate) async fn announced(
    pool: &EvmPool,
    at: &At,
    token: Address,
) -> Result<(Vec<TaxClassView>, Vec<(u8, u64)>, u64), ReadError> {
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
        .map(|c| view(c.taxClass, c.retiresAt != 0 && now >= c.retiresAt, &c.terms))
        .collect();
    Ok((all, coming, now))
}

fn view(id: u8, retired: bool, t: &TaxTerms) -> TaxClassView {
    TaxClassView {
        id,
        retired,
        mode: Some(t.mode),
        rate_min_ppm: t.taxRateLo,
        floor: t.taxFloor,
        rate_max_ppm: t.taxRateHi,
        cap: t.taxCap,
    }
}

/// The words a payment of `class` landed under, by the versions its record keeps, `[terms, least amounts, fee floors]`: each
/// row stays as its setter wrote it, after later changes and the class's retirement. Version 0 is a subject no setter had
/// touched, and the fee floors' of a payment without a fee leg: its words are 0 and nothing is asked. A number `token` has no
/// row of is the endpoint's failure, never the words in force.
#[cfg(any(feature = "pqz", feature = "zether"))]
pub(crate) async fn landing(
    pool: &EvmPool,
    at: &At,
    token: Address,
    class: u8,
    [terms, min_amt, floors]: [u16; 3],
    fee: String,
) -> Result<TaxLanding, ReadError> {
    let row = |from: u64| match from {
        0 => Err(malformed(at, "a version with no row")),
        _ => Ok(()),
    };
    let c = confTaxClassAtCall {
        taxClass: class,
        version: terms,
    };
    let c = view_at(pool, at, token, c).await?;
    row(c.inForceFrom)?;
    let mut out = TaxLanding {
        terms: view(class, false, &c.terms),
        min_amt: 0,
        fee_rate_min_ppm: 0,
        fee_floor: 0,
        fee,
    };
    if min_amt != 0 {
        let m = view_at(pool, at, token, confMinAmtAtCall { version: min_amt }).await?;
        row(m.inForceFrom)?;
        out.min_amt = m.minAmt;
    }
    if floors != 0 {
        let f = view_at(pool, at, token, confFeeFloorsAtCall { version: floors }).await?;
        row(f.inForceFrom)?;
        (out.fee_rate_min_ppm, out.fee_floor) = (f.feeRateLo, f.feeFloor);
    }
    Ok(out)
}

/// Whether `min_amt` leaves an outsider at most one net amount of a payment in some live class (PTX-0005): the net and its least
/// tax cannot pass `max_shielded`. A token without a live class is read as one whose tax is 0.
#[cfg(feature = "admin")]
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

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use alloy::sol_types::SolCall;

    fn words(of: &[u64]) -> Vec<u8> {
        of.iter()
            .flat_map(|x| alloy::primitives::U256::from(*x).to_be_bytes::<32>())
            .collect()
    }
    fn seen(t: &TaxTerms) -> (u8, u32, u64, u32, u64) {
        (t.mode, t.taxRateLo, t.taxFloor, t.taxRateHi, t.taxCap)
    }

    /// `confTaxClasses()` as the contract writes it, 14 words a class (`IRegulatedToken.ConfTaxClass`), from plain words: a world
    /// that answers by the reader's own struct cannot see a field the struct lacks. Two classes at different versions, for the
    /// first class alone reads the same without its last field; two rates in a class, for equal ones hide an exchange.
    #[test]
    fn two_classes_at_their_own_versions() {
        let class = |id: u64, (lo, hi): (u64, u64), version: u64| {
            [id, 1, lo, 11, hi, 12, 2, 3, 4, 5, 6, 7, 8, version]
        };
        let rows = [
            class(1, (80_000, 100_000), 2),
            class(2, (50_000, 60_000), 7),
        ];
        let ret = words(&[&[32, 2], &rows.concat()[..]].concat());
        let all = confTaxClassesCall::abi_decode_returns(&ret).unwrap();
        let of = |c: &ConfTaxClass| (c.taxClass, seen(&c.terms), seen(&c.pending), c.version);
        let got: Vec<_> = all.iter().map(of).collect();
        let pending = (2, 3, 4, 5, 6);
        let one = (1, 80_000, 11, 100_000, 12);
        let two = (1, 50_000, 11, 60_000, 12);
        assert_eq!(got, [(1, one, pending, 2), (2, two, pending, 7)]);
        let times: Vec<_> = all.iter().map(|c| (c.eta, c.retiresAt)).collect();
        assert_eq!(times, [(7, 8); 2]);
    }

    /// The three views by version against the contract's signatures and words, both written here: every world answers them by the
    /// file that asks.
    #[test]
    fn views_by_version_from_plain_words() {
        let ask = |signature: &str, args: &[u64]| {
            [
                &scaas_ua::keccak256(signature.as_bytes())[..4],
                &words(args),
            ]
            .concat()
        };
        let class = confTaxClassAtCall {
            taxClass: 2,
            version: 7,
        };
        let want = ask("confTaxClassAt(uint8,uint16)", &[2, 7]);
        assert_eq!(class.abi_encode(), want);
        let ret = words(&[1, 80_000, 11, 100_000, 12, 9]);
        let c = confTaxClassAtCall::abi_decode_returns(&ret).unwrap();
        assert_eq!(seen(&c.terms), (1, 80_000, 11, 100_000, 12));
        assert_eq!(c.inForceFrom, 9);

        let want = ask("confMinAmtAt(uint16)", &[7]);
        assert_eq!(confMinAmtAtCall { version: 7 }.abi_encode(), want);
        let m = confMinAmtAtCall::abi_decode_returns(&words(&[40, 9])).unwrap();
        assert_eq!((m.minAmt, m.inForceFrom), (40, 9));

        let want = ask("confFeeFloorsAt(uint16)", &[7]);
        assert_eq!(confFeeFloorsAtCall { version: 7 }.abi_encode(), want);
        let f = confFeeFloorsAtCall::abi_decode_returns(&words(&[10_000, 5, 9])).unwrap();
        assert_eq!((f.feeRateLo, f.feeFloor, f.inForceFrom), (10_000, 5, 9));
    }
}
