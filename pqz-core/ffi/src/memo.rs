//! The op 7 sender memo (P6-ANON plan §5.4, D11; CTR-PQZ-0023 / CTR-ZTH-0050 with M legs), feature `prove`:
//!
//! ```text
//! key  = HKDF-SHA256(IKM = pqzKeySeed, salt = ∅, info = "PQZ/memo/v1" ‖ chainUid ‖ token(20) ‖ fromUA ‖ sendCounter ‖ salt)  (32 B)
//! ks   = HKDF-Expand-SHA256(key, info = "PQZ/memo/ks/v1", L = 2 + 40·M)
//! memo = salt ‖ ((flags ‖ u8(M) ‖ (be8(a_j) ‖ toUA_j)_{j<M}) XOR ks)      flags bit0 = auditorOn      (18 + 40·M B)
//! ```
//!
//! `chainUid`, `token` (its low 20 bytes), `fromUA`, `sendCounter` (the 32-byte statement word as it stands, owner
//! 2026-12-02: no width conversion, no bound) and `salt` (the low 16 bytes of the salt word) are the op 7 header's words,
//! so the sender rebuilds the memo key from its seed and chain data alone;
//! the memo is bound by header word 19, whose preimage is CTR-PQZ-0034's (`memo ‖ ownTag`, on an opening token its openings'
//! hash too; it is not `keccak256(memo)` alone). No MAC (as classical): a wrong key or a tampered memo rebuilds
//! legs that miss the statement. The keystream label `"PQZ/memo/ks/v1"` (classical `"ZTX/memo/ks/v1"`) and the M
//! byte are controller proposals (decisions.md, P6-ANON S3), owner may override.
use hkdf::Hkdf;
use pqz_stmt::{Word, H_CHAIN_UID, H_FROM, H_SALT, H_SEND_COUNTER, H_TOKEN};
use sha2::Sha256;

/// `18 + 40·M`
pub const fn memo_len(m: usize) -> usize {
    18 + 40 * m
}

fn stream(key_seed: &[u8], header: &[Word; 20], salt: &[u8], len: usize) -> Option<Clear<Vec<u8>>> {
    let info = [
        &b"PQZ/memo/v1"[..],
        &header[H_CHAIN_UID],
        &header[H_TOKEN][12..],
        &header[H_FROM],
        &header[H_SEND_COUNTER],
        salt,
    ]
    .concat();
    // the memo key decrypts every memo of this counter: cleared on every exit (review 3w u3-3)
    let mut key = Clear([0u8; 32]);
    Hkdf::<Sha256>::new(None, key_seed)
        .expand(&info, &mut key.0)
        .ok()?;
    let mut ks = Clear(vec![0u8; len]);
    Hkdf::<Sha256>::from_prk(&key.0)
        .ok()?
        .expand(b"PQZ/memo/ks/v1", &mut ks.0)
        .ok()?;
    Some(ks)
}

/// A memo secret (the key, the keystream, the plaintext legs) cleared on drop (review 3w u3-3; best effort, as
/// `crate::pqzl::clear`)
struct Clear<T: AsMut<[u8]>>(T);

impl<T: AsMut<[u8]>> Drop for Clear<T> {
    fn drop(&mut self) {
        crate::pqzl::clear(self.0.as_mut());
    }
}

/// The memo of a transfer with `legs` = `(a_j, toUA_j)` in leg order under `header` (its salt, chainUid, token,
/// fromUA, sendCounter); `None` if M is 0 or over 203 (the keystream is one HKDF-SHA256
/// expand, at most 255 · 32 = 8,160 B, and M = 204 needs 2 + 40·M = 8,162 B; review R4-C8; op 7 builds M ≤ 8).
pub fn seal(
    key_seed: &[u8],
    header: &[Word; 20],
    aud: bool,
    legs: &[(u64, Word)],
) -> Option<Vec<u8>> {
    let m = u8::try_from(legs.len()).ok().filter(|&m| m > 0)?;
    let mut plain = Clear(Vec::with_capacity(memo_len(legs.len()) - 16)); // no reallocation: one buffer to clear
    plain.0.extend_from_slice(&[aud as u8, m]);
    for (a, ua) in legs {
        plain.0.extend_from_slice(&a.to_be_bytes());
        plain.0.extend_from_slice(ua);
    }
    let salt = &header[H_SALT][16..];
    let ks = stream(key_seed, header, salt, plain.0.len())?;
    let mut memo = salt.to_vec();
    memo.extend(plain.0.iter().zip(&ks.0).map(|(p, k)| p ^ k));
    Some(memo)
}

/// [`seal`] backwards (the salt from the memo, the rest of the key's inputs from `header`): `(auditorOn, legs)`;
/// `None` for a length that is not `18 + 40·M`, an M byte that disagrees with it, a flags byte other than 0 / 1, or M
/// over 203 (the HKDF-SHA256 output limit, as in [`seal`]).
pub fn open(key_seed: &[u8], header: &[Word; 20], memo: &[u8]) -> Option<(bool, Vec<(u64, Word)>)> {
    // M over 203 refused before the keystream is allocated (core L0 review M19, Codex C-2)
    if memo.len() < memo_len(1)
        || memo.len() > memo_len(203)
        || !(memo.len() - 18).is_multiple_of(40)
    {
        return None;
    }
    let ks = stream(key_seed, header, &memo[..16], memo.len() - 16)?;
    let plain = Clear(
        memo[16..]
            .iter()
            .zip(&ks.0)
            .map(|(c, k)| c ^ k)
            .collect::<Vec<u8>>(),
    );
    let (flags, m) = (plain.0[0], plain.0[1] as usize);
    if flags > 1 || memo_len(m) != memo.len() {
        return None;
    }
    let legs = plain.0[2..]
        .as_chunks::<40>()
        .0
        .iter()
        .map(|c| {
            (
                u64::from_be_bytes(c[..8].try_into().unwrap_or_default()),
                c[8..].try_into().unwrap_or_default(),
            )
        })
        .collect();
    Some((flags == 1, legs))
}
