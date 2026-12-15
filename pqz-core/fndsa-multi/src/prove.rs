// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! `prove` (CTR-PQZ-0050), behind the feature `prove`: off in the node's build. UNAUDITED.

use aerie_falcon::{
    AggregationRecord, AggregationStatement, CanonicalPublicKeyBytes, CanonicalSignatureBytes,
    Falcon512, SaltMode,
};
use aerie_prover::{prove_aggregate_with_mode, AggregationWitness, FalconAggregateSetup};
use falcon::round3::falcon as r3;

use crate::{verify, KEY_BYTES, MAX_COUNT, MESSAGE_BYTES, OP_VERIFY_512};

/// A padded round-3 Falcon-512 signature: `0x39 ‖ salt (40) ‖ compressed s2`, zero-padded.
pub const SIGNATURE_BYTES: usize = 666;
const SIGNATURE_HEADER: u8 = 0x39;
const KEY_HEADER: u8 = 0x09;
const LOGN: u32 = 9;

/// Why `prove` returns no proof.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProveRefusal {
    /// The message is not 32 bytes (CTR-PQZ-0045).
    MessageLength,
    /// No record, more than [`crate::MAX_COUNT`], or not one signature per key.
    BadCount,
    /// Key `index` is not a canonical `fndsa512` key.
    BadKey { index: usize },
    /// Signature `index` is one `FnDsa.sol`'s `Falcon.verify` refuses for its key and the message.
    BadSignature { index: usize },
    /// The prover failed, or its proof did not pass [`verify`]: never a verdict on the records.
    Fault,
}

/// The per-record frame of CTR-PQZ-0047 over `keys[i]` and `signatures[i]`, all over `message`. Every signature is
/// checked first as `FnDsa.sol` checks it and the first bad one is refused by index; the proof is returned only if
/// [`verify`] accepts it on the input of CTR-PQZ-0052.
pub fn prove(
    message: &[u8],
    keys: &[&[u8]],
    signatures: &[&[u8]],
) -> Result<Vec<u8>, ProveRefusal> {
    prove_checked(message, keys, signatures, |_| {})
}

/// [`prove`] with one byte of the proof flipped before the self-verify: the test of that check.
#[cfg(feature = "test-hooks")]
#[doc(hidden)]
pub fn prove_with_fault(
    message: &[u8],
    keys: &[&[u8]],
    signatures: &[&[u8]],
) -> Result<Vec<u8>, ProveRefusal> {
    prove_checked(message, keys, signatures, |proof| {
        if let Some(last) = proof.last_mut() {
            *last ^= 1;
        }
    })
}

fn prove_checked(
    message: &[u8],
    keys: &[&[u8]],
    signatures: &[&[u8]],
    fault: impl FnOnce(&mut Vec<u8>),
) -> Result<Vec<u8>, ProveRefusal> {
    if message.len() != MESSAGE_BYTES {
        return Err(ProveRefusal::MessageLength);
    }
    let count = keys.len();
    if !(1..=MAX_COUNT).contains(&count) || signatures.len() != count {
        return Err(ProveRefusal::BadCount);
    }
    let mut tmp = vec![0; r3::falcon_tmpsize_verify(LOGN)];
    let mut records = Vec::with_capacity(count);
    let mut witness = Vec::with_capacity(count);
    for (index, (key, signature)) in keys.iter().zip(signatures).enumerate() {
        let parsed = CanonicalPublicKeyBytes::<Falcon512>::parse(key)
            .map_err(|_| ProveRefusal::BadKey { index })?;
        if !falcon_verify(key, message, signature, &mut tmp) {
            return Err(ProveRefusal::BadSignature { index });
        }
        records.push(
            AggregationRecord::new(parsed, message.to_vec()).map_err(|_| ProveRefusal::Fault)?,
        );
        witness.push(
            CanonicalSignatureBytes::<Falcon512>::parse(signature)
                .map_err(|_| ProveRefusal::Fault)?,
        );
    }
    let statement = AggregationStatement::new(records).map_err(|_| ProveRefusal::Fault)?;
    let witness = AggregationWitness::new(witness).map_err(|_| ProveRefusal::Fault)?;
    let setup = FalconAggregateSetup::<Falcon512>::new(count).map_err(|_| ProveRefusal::Fault)?;
    let mut proof = prove_aggregate_with_mode(&setup, &statement, &witness, SaltMode::PerRecord)
        .map_err(|_| ProveRefusal::Fault)?;
    fault(&mut proof);

    let mut input = Vec::with_capacity(3 + MESSAGE_BYTES + KEY_BYTES * count + proof.len());
    input.push(OP_VERIFY_512);
    input.extend_from_slice(
        &u16::try_from(count)
            .map_err(|_| ProveRefusal::Fault)?
            .to_be_bytes(),
    );
    input.extend_from_slice(message);
    keys.iter().for_each(|key| input.extend_from_slice(key));
    input.extend_from_slice(&proof);
    verify(&input).map_err(|_| ProveRefusal::Fault)?;
    Ok(proof)
}

/// `FnDsa.sol`'s `Falcon.verify` at `logn` 9: the key `0x09 ‖ h` (897 bytes), the padded signature `0x39 ‖ salt ‖
/// compressed s2` (666 bytes), the reference `comp_decode` (no "−0", `|v| ≤ 2047`, every bit after the last
/// coefficient zero), `HashToPoint(SHAKE256(salt ‖ message))`, the norm at most `⌊β²⌋`: `falcon-rs` round-3, the
/// registry's signer, with the padded format forced.
fn falcon_verify(key: &[u8], message: &[u8], signature: &[u8], tmp: &mut [u8]) -> bool {
    key.len() == KEY_BYTES
        && key[0] == KEY_HEADER
        && signature.len() == SIGNATURE_BYTES
        && signature[0] == SIGNATURE_HEADER
        && r3::falcon_verify(signature, r3::FALCON_SIG_PADDED, key, message, tmp) == 0
}
