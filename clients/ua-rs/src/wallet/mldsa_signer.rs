// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The per-key ML-DSA signer (verifier-pq-sign Task 0a, Q16; VS-0014): one ML-DSA-44 / -65 / -87 key in a store of its own,
//! built from its 32-byte seed ξ with a named kind, or derived from a BIP-39 mnemonic at a kind, account and index exactly as
//! [`Wallet::ua_key`] (the source wallet is dropped, its arena wiped, before this returns). It signs [`MlDsaSigner::sign_ua`]
//! only, for the purposes named when it is built (`PolicyRefused` for any other), hedged with the OS RNG as every wallet PQ
//! signature (`Rng` on its failure); its secret lives in its own arena, wiped when the signer drops. No secret accessor, no
//! `Clone`, no `Debug`. UNAUDITED.
use super::{pqsign, Error, Result, SecretStore, UaKey, Wallet};

/// One ML-DSA key and the purposes it signs; `Send + Sync`.
pub struct MlDsaSigner {
    key: UaKey,
    /// `uaOf(kind, key_data)`, set at build (review A-3: never a default)
    ua: [u8; 32],
    purposes: Vec<[u8; 32]>,
}

fn mldsa(kind: u16) -> Result<()> {
    match kind {
        0x0130 | 0x0131 | 0x0134 => Ok(()),
        _ => Err(Error::Argument),
    }
}

impl MlDsaSigner {
    /// The signer of ML-DSA kind `kind` (`0x0130`, `0x0131`, `0x0134`) from its 32-byte seed ξ (FIPS 204 `KeyGen_internal`),
    /// signing `purposes` only. `Argument` for another kind or a seed of another length.
    pub fn from_seed(kind: u16, xi: &[u8], purposes: &[[u8; 32]]) -> Result<Self> {
        mldsa(kind)?;
        if xi.len() != 32 {
            return Err(Error::Argument);
        }
        let (secret, key_data) = pqsign::keypair(kind, xi)?;
        let ua = crate::derive_ua(kind, &key_data, false)?;
        Ok(Self {
            key: UaKey {
                kind,
                account: u32::MAX,
                index: u32::MAX,
                key_data,
                ua: Some(ua),
                secret: SecretStore::single(&secret)?,
                imported: false,
            },
            ua,
            purposes: purposes.to_vec(),
        })
    }

    /// The signer of the key [`Wallet::ua_key`] derives from `words` (12 to 24 English words, checked as
    /// [`Wallet::from_mnemonic`]) and `bip39_passphrase` at `kind` / `account` / `index`, copied into a store of its own; the
    /// source wallet is dropped (its arena wiped) before this returns. `Argument` for a kind that is not ML-DSA, a bad mnemonic
    /// or a value ≥ 2^31.
    pub fn from_mnemonic(
        words: &str,
        bip39_passphrase: &str,
        kind: u16,
        account: u32,
        index: u32,
        purposes: &[[u8; 32]],
    ) -> Result<Self> {
        mldsa(kind)?;
        let w = Wallet::from_mnemonic(words, bip39_passphrase)?;
        let k = w.ua_key(kind, account, index)?;
        let s = k.secret.with(|xi| Self::from_seed(kind, xi, purposes))??;
        drop(k);
        drop(w);
        Ok(s)
    }

    pub fn kind(&self) -> u16 {
        self.key.kind
    }
    pub fn key_data(&self) -> Vec<u8> {
        self.key.key_data.clone()
    }
    /// The UA, `uaOf(kind, key_data)`.
    pub fn ua(&self) -> [u8; 32] {
        self.ua
    }

    /// The signature of `uaMessage(kind, purpose, digest)` ([`UaKey::sign_ua`]); `PolicyRefused` for a purpose not named at
    /// build, `Rng` if the OS RNG fails (nothing signed).
    pub fn sign_ua(&self, purpose: &[u8; 32], digest: &[u8; 32]) -> Result<Vec<u8>> {
        if !self.purposes.contains(purpose) {
            return Err(Error::PolicyRefused);
        }
        self.key.sign_ua(purpose, digest)
    }
}

// its store is its own: the last handle's drop drops the arena, each chunk wiped at release (a marker held true by the test
// `source_and_signer_arenas_are_wiped`, tests/mldsa_signer.rs, feature `vectors`; review A-3)
impl zeroize::ZeroizeOnDrop for MlDsaSigner {}

// review E-2: the ML-DSA key ua-rs expands for each signature (`pqsign::seed_key`: ξ, ρ, K, tr, s1, s2, t0 and their NTT
// forms) is zeroed at its drop only with `ml-dsa`'s `zeroize` feature, which `wallet` turns on; this fails the build if it
// ever goes
const _: fn() = || {
    fn wiped<T: zeroize::ZeroizeOnDrop>() {}
    wiped::<ml_dsa::SigningKey<ml_dsa::MlDsa44>>();
    wiped::<ml_dsa::SigningKey<ml_dsa::MlDsa65>>();
    wiped::<ml_dsa::SigningKey<ml_dsa::MlDsa87>>();
    wiped::<ml_dsa::ExpandedSigningKey<ml_dsa::MlDsa65>>();
};
