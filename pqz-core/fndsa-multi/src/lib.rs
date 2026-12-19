// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! `fndsa512-multi` L0: the aggregate proof of N Falcon-512 signatures (spec 2026-12-13-fndsa-multi-l01). UNAUDITED.
//!
//! [`verify`] takes the precompile input of CTR-PQZ-0052, `op ‖ BE16(count) ‖ message ‖ keys ‖ proof`, and returns
//! valid or exactly one named [`Refusal`] (CTR-PQZ-0051). Every length is checked before an allocation that depends on
//! it; nothing here panics on an input. One thread; no clock or floating point reaches the verdict.

use std::sync::OnceLock;

#[cfg(feature = "prove")]
mod prove;
#[cfg(feature = "test-hooks")]
pub use prove::prove_with_fault;
#[cfg(feature = "prove")]
pub use prove::{prove, ProveRefusal, SIGNATURE_BYTES};

use aerie_falcon::protocol::wire::peek_pcs_proof_header;
use aerie_falcon::{
    verify_aggregate, AggregationError, AggregationParams, AggregationRecord, AggregationStatement,
    CanonicalPublicKeyBytes, Falcon512, FalconParams, FalconVerifierSetup, SaltMode,
};

/// `op` of a Falcon-512 aggregate check.
pub const OP_VERIFY_512: u8 = 1;
/// The most records in one proof (CTR-PQZ-0045; owner 2026-12-15: 1,024, was 512).
pub const MAX_COUNT: usize = 1_024;
/// A `fndsa512` key: `0x09 ‖ h`, 512 coefficients of 14 bits.
pub const KEY_BYTES: usize = 897;
pub const MESSAGE_BYTES: usize = 32;
/// `op`, `count`, `message`.
pub const PREFIX_BYTES: usize = 3 + MESSAGE_BYTES;
/// The frame header: magic, `LE16` version, degree byte, `LE64` record count.
pub const FRAME_HEADER_BYTES: usize = 27;
pub const SALT_BYTES: usize = 40;
/// The largest proof body (after the header and the salts) the decoder accepts for `k` = 3 to 10, derived from the
/// wire grammar (`tests/max_body.rs`; the largest is at `k = 10`).
pub const MAX_BODY: usize = 68_604;
/// The input limit: `hi(MAX_COUNT)`.
pub const MAX_INPUT: usize = hi(MAX_COUNT);

/// The shortest input for `count` records: the prefix, the keys, the frame header, the salts and one body byte.
#[must_use]
pub const fn lo(count: usize) -> usize {
    PREFIX_BYTES + KEY_BYTES * count + FRAME_HEADER_BYTES + SALT_BYTES * count + 1
}

/// The longest input for `count` records: as [`lo`] with a body of [`MAX_BODY`].
#[must_use]
pub const fn hi(count: usize) -> usize {
    lo(count) - 1 + MAX_BODY
}

/// Why an input is not a valid aggregate (CTR-PQZ-0051); on chain each is the word `…00`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Refusal {
    /// `op` is not [`OP_VERIFY_512`], or the input is empty.
    BadOp,
    /// The input is outside `lo(count) ..= hi(count)`.
    BadLength,
    /// `count` is not 1 to [`MAX_COUNT`].
    BadCount,
    /// Key `index` is not a canonical `fndsa512` key (header `0x09`, every coefficient `< q`).
    BadKey { index: usize },
    /// The frame is not the round-3 per-record frame for `count` records, or its body does not decode.
    BadFrame,
    /// The input is longer than [`MAX_INPUT`]: on chain a failed call, not a verdict.
    ProofTooLong,
    /// The proof does not verify for these records.
    Rejected,
    /// A fault of this node (a verifier setup that did not build), never a verdict on the input.
    Fault,
}

/// Check one precompile input. `Ok(())` is the word `…01`.
pub fn verify(input: &[u8]) -> Result<(), Refusal> {
    if input.len() > MAX_INPUT {
        return Err(Refusal::ProofTooLong);
    }
    if input.first() != Some(&OP_VERIFY_512) {
        return Err(Refusal::BadOp);
    }
    let count = match input.get(1..3) {
        Some(c) => usize::from(u16::from_be_bytes([c[0], c[1]])),
        None => return Err(Refusal::BadLength),
    };
    if !(1..=MAX_COUNT).contains(&count) {
        return Err(Refusal::BadCount);
    }
    if !(lo(count)..=hi(count)).contains(&input.len()) {
        return Err(Refusal::BadLength);
    }
    let message = &input[3..PREFIX_BYTES];
    let (keys, proof) = input[PREFIX_BYTES..].split_at(KEY_BYTES * count);
    let keys = parse_keys::<Falcon512>(keys)?;
    check_frame(proof, count)?;
    let records = keys
        .into_iter()
        .map(|key| AggregationRecord::new(key, message.to_vec()))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| Refusal::Fault)?;
    let statement = AggregationStatement::new(records).map_err(|_| Refusal::Fault)?;
    let setup = setup_for(count)?;
    verify_aggregate(&setup, &statement, proof).map_err(|e| match e {
        AggregationError::MalformedProof(_) | AggregationError::StatementMismatch(_) => {
            Refusal::BadFrame
        }
        AggregationError::ProofRejected { .. } => Refusal::Rejected,
        _ => Refusal::Fault,
    })
}

/// The keys of parameter set `P`, in order; the first non-canonical one is named by its index. The header byte is the
/// set's degree (`0x09` for Falcon-512, `0x0A` for Falcon-1024): a key of the other set is refused.
fn parse_keys<P: FalconParams>(keys: &[u8]) -> Result<Vec<CanonicalPublicKeyBytes<P>>, Refusal> {
    keys.chunks_exact(P::PUBLIC_KEY_BYTES)
        .enumerate()
        .map(|(index, key)| {
            CanonicalPublicKeyBytes::<P>::parse(key).map_err(|_| Refusal::BadKey { index })
        })
        .collect()
}

/// Only the round-3 per-record frame (CTR-PQZ-0047) for `count` records, checked before any verifier setup is built
/// (CTR-PQZ-0052, review A-1) by Aerie's own header check, the one its verify entry runs first: the magic (Aerie also
/// takes the common-salt frame, refused here), version 1, degree byte 9, record count `count`; else `BadFrame`.
fn check_frame(proof: &[u8], count: usize) -> Result<(), Refusal> {
    match peek_pcs_proof_header(Falcon512::DEGREE_ID, proof) {
        Ok((SaltMode::PerRecord, records)) if records == count => Ok(()),
        _ => Err(Refusal::BadFrame),
    }
}

/// The Akita setups of `2^k`, `k` = 3 to 10, each built at its first use.
static SETUPS: [OnceLock<Option<FalconVerifierSetup<Falcon512>>>; 8] =
    [const { OnceLock::new() }; 8];

/// Whether this process has built the setup of `2^k` (the tests of the check order only).
#[cfg(feature = "test-hooks")]
#[doc(hidden)]
#[must_use]
pub fn setup_built(k: usize) -> bool {
    SETUPS[k - 3].get().is_some()
}

/// The verifier setup for `count` records: the Akita setup of `2^k`, `k = max(3, ⌈log2 count⌉)`, built at its first
/// use and kept; the wrapper that holds the live count built on every call, so no verdict depends on the calls before
/// it (CTR-PQZ-0051).
fn setup_for(count: usize) -> Result<FalconVerifierSetup<Falcon512>, Refusal> {
    let k = (count.next_power_of_two().trailing_zeros() as usize).max(3);
    let base = SETUPS[k - 3]
        .get_or_init(|| FalconVerifierSetup::new(1 << k).ok())
        .as_ref()
        .ok_or(Refusal::Fault)?;
    FalconVerifierSetup::from_derived_setup(count, base.akita().setup().clone())
        .map_err(|_| Refusal::Fault)
}

#[cfg(test)]
mod tests {
    use super::*;
    use aerie_falcon::Falcon1024;

    /// A key whose coefficients are all 0, under `header`, `len` bytes long.
    fn zero_key(header: u8, len: usize) -> Vec<u8> {
        let mut key = vec![0; len];
        key[0] = header;
        key
    }

    /// The header's degree byte binds the parameter set, both ways: a Falcon-512 key where a Falcon-1024 key is
    /// expected, and the other way round, is a bad key; each set's own header is a key (the controls).
    #[test]
    fn a_key_of_the_other_parameter_set_is_refused() {
        assert_eq!(
            parse_keys::<Falcon512>(&zero_key(0x09, 897)).map(|k| k.len()),
            Ok(1)
        );
        assert_eq!(
            parse_keys::<Falcon512>(&zero_key(0x0a, 897)).err(),
            Some(Refusal::BadKey { index: 0 })
        );
        assert_eq!(
            parse_keys::<Falcon1024>(&zero_key(0x0a, 1793)).map(|k| k.len()),
            Ok(1)
        );
        assert_eq!(
            parse_keys::<Falcon1024>(&zero_key(0x09, 1793)).err(),
            Some(Refusal::BadKey { index: 0 })
        );
    }
}
