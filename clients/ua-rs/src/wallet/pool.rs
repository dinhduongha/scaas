// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The Zether pool's seed derivations in the key worker and its spend handle (zether-pool L3 Task 8; anonymity ua-rs spec
//! ZAP-0053; clientkeys `zether-pool.js`, rows `smartcontracts/vectors/zether-pool/derivations.json`):
//!
//! ```text
//! poolSeed = HKDF-SHA256(BIP-39 seed, "scaas.zether-pool.v1", "scaas.zether-pool.1" ‖ ua, 32)
//! fvkSeed  = HKDF(poolSeed, ∅, "SCAAS-ZAP-FVK-V1" ‖ chainUid ‖ token, 32)   ivkSeed = HKDF(fvkSeed, ∅, "SCAAS-ZAP-IVK-V1", 32)
//! ivkSeed_v = HKDF(ivkSeed, ∅, "SCAAS-ZAP-IVK-VER-V1" ‖ u64be(v), 32)
//! F_s(info) = OS2IP(HKDF(s, ∅, info, 64)) mod r, on 0 again with info ‖ u32be(c), c = 1, 2, …
//! ask = F_poolSeed("SCAAS-ZAP-ASK-V1" ‖ chainUid ‖ token)   nk = F_fvkSeed("SCAAS-ZAP-NK-V1")
//! d_0 = F_ivkSeed("SCAAS-ZAP-ADDR-V1" ‖ u32be(0))   d_k = F_ivkSeed_v("SCAAS-ZAP-ADDR-V1" ‖ u32be(k)), k ≥ 1
//! a = hash2(OWNER, hash2(IVK, hash2(AK, ask, 0), nk), d)
//! ρ = F_fvkSeed("SCAAS-ZAP-RHO-V1" ‖ chainUid ‖ token ‖ u8(source) ‖ u64be(nonce) ‖ salt(16) ‖ Fr32be(owner))
//! ρ′ = F_fvkSeed("SCAAS-ZAP-CHANGE-V1" ‖ chainUid ‖ token ‖ Fr32be(nf) [‖ Fr32be(owner2)])
//! creator memo key = HKDF(fvkSeed, ∅, "SCAAS-ZAP-CREATOR-MEMO-V1" ‖ chainUid ‖ token ‖ Fr32be(leaf), 32)
//! ```
//!
//! The delivery's seal and open, the creator memo and the dummy are [`delivery`]'s (Task 10); the kept entries and the
//! SDK's records, each sealed on its own under a key of the handle, [`kept`]'s; the view keys, their export and import
//! and the view handles, [`view`]'s (Task 14, ZAP-0087).
//!
//! The spend handle ([`ZetherPoolSpend`], [`super::Wallet::zether_pool_spend`]) is keyed by `(ua, chainUid, token)`: its slot
//! in this wallet's arena holds `poolSeed`, every other value is derived from it per call under the store's guard, and no
//! call takes another wallet's seed. `poolSeed`'s branch has its own salt: never derived from or into a signing, Zether,
//! BLS or KEM key. `lock()` revokes the handle (`KeyRevoked`). No secret has an accessor outside feature `vectors`; a
//! deposit's `ρ` takes 16 fresh bytes of the OS generator per build. Poseidon and the reduction mod `r` are the pool
//! crate's (`zether_pool::tree::words`, bytes only). UNAUDITED.
use super::aead::hkdf_sha256;
use super::store::{Handle, SecretStore};
use super::{Error, KeyId, Result};
use ::zether_pool::poseidon::{fr_from_be32, tag};
use ::zether_pool::tree::words::{hash2_word, reduce_wide};
use rand_core::{OsRng, RngCore};
use std::sync::Arc;
use zeroize::Zeroizing;

/// A 32-byte big-endian field word.
pub type Word = [u8; 32];

mod custody;
mod delivery;
mod deposit;
mod hidden;
use super::issue;
mod kept;
mod pay_tax;
mod ragequit;
mod recover;
mod scan;
mod signed;
mod view;
mod withdraw;
pub use custody::{custody_check, CustodyAsked, CustodyRecord, CustodyShown, CustodyVerdict};
#[cfg(feature = "vectors")]
pub use delivery::{
    vectors_creator_memo_open, vectors_creator_memo_seal, vectors_delivery_aad,
    vectors_delivery_key, vectors_open_with, vectors_seal_to,
};
pub use delivery::{Delivery, Opened, SealedDelivery, POOL_DUMMY_DRAWS};
pub use deposit::{
    cosign_deposit_public, DepositShown, DepositSigner, OutgoingEntry, PublicDeposit,
    PublicDepositArgs,
};
#[cfg(feature = "vectors")]
pub use hidden::vectors_deposit_hidden_row;
pub use hidden::{DepositBytes, HiddenDeposit, HiddenDepositArgs};
#[cfg(feature = "vectors")]
pub use kept::{vectors_box_key_aad, vectors_pool_entry_parses, vectors_record_key_aad};
pub use kept::{
    KeptNote, KeptRead, POOL_ENTRY_LEN, POOL_ENTRY_PLAIN, POOL_KEPT_MAX, POOL_MARK_HEAD,
    POOL_MARK_HEAD_UNKNOWN, POOL_MARK_IMPORTED, POOL_MARK_OUTGOING, POOL_MARK_REOPENABLE,
    POOL_POSITION_UNKNOWN, POOL_RECORD_TYPES,
};
pub use pay_tax::{
    PoolTaxArgs, PoolTaxPayment, PoolTaxSecondPayment, TaxWithdrawBytes, TaxWithdrawStmtBytes,
};
#[cfg(feature = "vectors")]
pub use ragequit::vectors_ragequit_row;
pub use ragequit::{sign_ragequit, LabelRecord, Ragequit, RagequitArgs, RagequitShown};
#[cfg(feature = "vectors")]
pub use recover::vectors_pool_word_reads;
pub use recover::{
    KeptEntry, LineEnd, LineRoot, PoolAmount, PoolDepositRecord, PoolSpendRecord, PoolTaxCredit,
    PoolTaxPaid, ReceivedCredit, RecoverInput, RecoverOut, RecoveredLine, RecoveredSpend,
};
pub use scan::{DeliveryRecord, ImportOut, PoolPages, ResendFrom, Resent, ScanNote, ScanOut};
pub use signed::{check_exclude, sign_asp_root, sign_exclude, AspRootShown, ExcludeShown};
#[cfg(feature = "vectors")]
pub use view::{vectors_pool_views, vectors_view_key_parse};
pub use view::{
    zether_pool_view_import, Dedication, KemRecordPair, ViewFull, ViewIncoming, ViewKeyExport,
    ViewKeyImported, ViewKeyNamed, ViewKeyTerms, ZetherPoolView, ZetherPoolViewHandle,
    POOL_DEDICATIONS_MAX, POOL_KNOWN_VERSIONS_MAX, POOL_VIEW_KEY_MAX,
};
#[cfg(feature = "vectors")]
pub use withdraw::{vectors_withdraw_row, DrawBytes, RowProver, WithdrawRow};
pub use withdraw::{
    CreditBytes, LinkBytes, NoteOpening, SecondWithdrawal, TransferShown, WithdrawArgs,
    WithdrawAuditor, WithdrawSecondAuditor,
    WithdrawBytes, WithdrawPayout, WithdrawStmtBytes, Withdrawal,
};

thread_local! {
    static KEY_USES: core::cell::Cell<usize> = const { core::cell::Cell::new(0) };
}

/// One use of a pool handle's secret by a call that decrypts or unseals (a refusal of its inputs comes before any).
fn key_used() {
    KEY_USES.with(|n| n.set(n.get() + 1));
}

/// Test-only (feature `vectors`): how many times a pool handle on this thread used its secret to open a delivery or an
/// entry (spec no-decryption-oracle §5: "key unused" on a refusal of the inputs).
#[cfg(feature = "vectors")]
pub fn vectors_pool_key_uses() -> usize {
    KEY_USES.with(|n| n.get())
}

const POOL_SALT: &[u8] = b"scaas.zether-pool.v1";
const POOL_INFO: &[u8] = b"scaas.zether-pool.1";

fn hkdf32(ikm: &[u8], salt: &[u8], info: &[&[u8]]) -> Result<Zeroizing<Vec<u8>>> {
    hkdf_sha256(ikm, salt, &info.concat(), 32)
}

/// `F_s` with the 64-byte draw given (the rows inject a first zero).
fn fs_with(
    info: &[u8],
    draw: impl Fn(&[u8]) -> Result<Zeroizing<Vec<u8>>>,
) -> Result<Zeroizing<Word>> {
    let mut c = 0u32;
    loop {
        let i = if c == 0 {
            info.to_vec()
        } else {
            [info, &c.to_be_bytes()].concat()
        };
        let v = Zeroizing::new(reduce_wide(&draw(&i)?));
        if *v != [0; 32] {
            return Ok(v);
        }
        c = c.checked_add(1).ok_or(Error::Argument)?;
    }
}

fn fs(s: &[u8], info: &[&[u8]]) -> Result<Zeroizing<Word>> {
    fs_with(&info.concat(), |i| hkdf_sha256(s, &[], i, 64))
}

fn h2(t: u64, x: &Word, y: &Word) -> Result<Word> {
    hash2_word(t, x, y).map_err(|_| Error::Argument)
}

/// `Argument` unless `w < r`.
fn canonical(w: &Word) -> Result<()> {
    fr_from_be32(w).map(|_| ()).ok_or(Error::Argument)
}

/// `ivkSeed = HKDF(fvkSeed, ∅, "SCAAS-ZAP-IVK-V1", 32)`.
fn ivk_of(fvk: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    hkdf32(fvk, &[], &[b"SCAAS-ZAP-IVK-V1"])
}

/// `ivkSeed_v = HKDF(ivkSeed, ∅, "SCAAS-ZAP-IVK-VER-V1" ‖ u64be(v), 32)`.
fn ivk_v_of(ivk: &[u8], version: u64) -> Result<Zeroizing<Vec<u8>>> {
    hkdf32(ivk, &[], &[b"SCAAS-ZAP-IVK-VER-V1", &version.to_be_bytes()])
}

/// `nk = F_fvkSeed("SCAAS-ZAP-NK-V1")`.
fn nk_of(fvk: &[u8]) -> Result<Zeroizing<Word>> {
    fs(fvk, &[b"SCAAS-ZAP-NK-V1"])
}

/// `o = hash2(IVK, ak, nk)`.
fn o_of(ak: &Word, nk: &Word) -> Result<Zeroizing<Word>> {
    Ok(Zeroizing::new(h2(tag::IVK, ak, nk)?))
}

/// `d_k = F_branch("SCAAS-ZAP-ADDR-V1" ‖ u32be(k))`: `ivkSeed` for `k = 0`, `ivkSeed_v` for `k ≥ 1`.
fn diversifier_of(branch: &[u8], k: u32) -> Result<Zeroizing<Word>> {
    fs(branch, &[b"SCAAS-ZAP-ADDR-V1", &k.to_be_bytes()])
}

/// `poolSeed` of `ua` from the BIP-39 seed.
fn pool_seed(seed: &[u8; 64], ua: &Word) -> Result<Zeroizing<Vec<u8>>> {
    hkdf32(seed, POOL_SALT, &[POOL_INFO, ua])
}

/// [`super::Wallet::zether_pool_spend`].
pub(crate) fn derive(
    store: &Arc<SecretStore>,
    ua: Word,
    chain_uid: Word,
    token: [u8; 20],
) -> Result<ZetherPoolSpend> {
    crate::facade::release_or_unlocked()?;
    let (secret, _) = store.key(KeyId::ZetherPool(ua, chain_uid, token), |seed| {
        Ok((pool_seed(seed, &ua)?, Vec::new()))
    })?;
    Ok(ZetherPoolSpend {
        ua,
        chain_uid,
        token,
        secret,
    })
}

/// The pool's spend handle of one UA on one `(chainUid, token)` (ZAP-0053): this wallet's store, the generation and the
/// slot of `poolSeed`; no secret bytes of its own. Neither `Clone` nor `Debug`:
/// ```compile_fail,E0277
/// fn need<T: Clone>() {}
/// need::<scaas_ua::wallet::ZetherPoolSpend>();
/// ```
#[cfg_attr(
    not(feature = "vectors"),
    doc = "A release build (no feature `vectors`) has no accessor of a secret of the chain (ZAP-0053):",
    doc = "```compile_fail,E0599",
    doc = "fn f(k: &scaas_ua::wallet::ZetherPoolSpend) {",
    doc = "    let _ = k.vectors_chain();",
    doc = "}",
    doc = "```",
    doc = "```compile_fail,E0599",
    doc = "fn f(k: &scaas_ua::wallet::ZetherPoolSpend) {",
    doc = "    let _ = k.vectors_rho(1, 0, &[0; 16], &[0; 32]);",
    doc = "}",
    doc = "```",
    doc = "```compile_fail,E0599",
    doc = "fn f(k: &scaas_ua::wallet::ZetherPoolSpend) {",
    doc = "    let _ = k.vectors_creator_memo_key(&[0; 32]);",
    doc = "}",
    doc = "```",
    doc = "```compile_fail,E0425",
    doc = "let _ = scaas_ua::wallet::vectors_pool_fs(&[0; 32], b\"\", false);",
    doc = "```"
)]
pub struct ZetherPoolSpend {
    ua: Word,
    chain_uid: Word,
    token: [u8; 20],
    secret: Handle,
}

/// The Zether handle as the issuance check's issuer (`issue.rs`, one for both families): family 1, `a_k` 32 B.
impl issue::Issuer for ZetherPoolSpend {
    fn pool(&self) -> (Word, Word, [u8; 20]) {
        (self.ua, self.chain_uid, self.token)
    }
    fn family(&self) -> u8 {
        1
    }
    fn kem_pk(&self, version: u64) -> Result<Vec<u8>> {
        Ok(super::kem::payment_kem_key_of(&self.secret, self.ua, 1, version)?.kem_pk())
    }
    fn addr(&self, version: u64, k: u32) -> Result<Vec<u8>> {
        Ok(self.address(version, k)?.to_vec())
    }
    fn one_wallet(&self, key: &super::UaKey) -> Result<()> {
        self.same_wallet(key)
    }
    fn own_seed_address(
        &self,
        key: &super::UaKey,
        version: u64,
        k: u32,
    ) -> Result<Option<Vec<u8>>> {
        own_seed_address(key, (self.ua, self.chain_uid, self.token), version, k)
    }
}

/// The address the seed of `key`'s wallet derives for the pool `(ua, chainUid, token)` at `(version, k)` (owner ruling
/// 2026-12-23: a published request's address compared with the signing wallet's own); `None` for a store with no seed.
pub(crate) fn own_seed_address(
    key: &super::UaKey,
    (ua, chain_uid, token): (Word, Word, [u8; 20]),
    version: u64,
    k: u32,
) -> Result<Option<Vec<u8>>> {
    // a wallet locked meanwhile: the key's own refusal
    let revoked = |e| match e {
        Error::WalletLocked => Error::KeyRevoked,
        e => e,
    };
    let store = key.secret_store();
    if !store.has_seed().map_err(revoked)? {
        return Ok(None);
    }
    let h = derive(store, ua, chain_uid, token).map_err(revoked)?;
    Ok(Some(h.address(version, k)?.to_vec()))
}

impl ZetherPoolSpend {
    pub fn ua(&self) -> Word {
        self.ua
    }
    pub fn chain_uid(&self) -> Word {
        self.chain_uid
    }
    pub fn token(&self) -> [u8; 20] {
        self.token
    }

    /// Review cx-F-1 (ZAP-0053, ZAP-0074): `key`, a wallet key, is of this handle's wallet (its store); `Argument`
    /// otherwise. An external key (no store) passes: its binding to this wallet is the caller's.
    pub(crate) fn same_wallet(&self, key: &dyn super::Signer) -> Result<()> {
        super::one_store(self.secret.store_id(), key.wallet_store())
    }

    /// `f` over `poolSeed` under the store's guard: `KeyRevoked` once the wallet was locked.
    fn with_seed<T>(&self, f: impl FnOnce(&[u8]) -> Result<T>) -> Result<T> {
        self.secret.with(f)?
    }

    fn fvk(&self, ps: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        hkdf32(
            ps,
            &[],
            &[b"SCAAS-ZAP-FVK-V1", &self.chain_uid, &self.token],
        )
    }

    fn ivk_seed(&self, ps: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        ivk_of(&self.fvk(ps)?)
    }

    fn ivk_seed_v(&self, ps: &[u8], version: u64) -> Result<Zeroizing<Vec<u8>>> {
        ivk_v_of(&self.ivk_seed(ps)?, version)
    }

    fn ask(&self, ps: &[u8]) -> Result<Zeroizing<Word>> {
        fs(ps, &[b"SCAAS-ZAP-ASK-V1", &self.chain_uid, &self.token])
    }

    fn nk(&self, ps: &[u8]) -> Result<Zeroizing<Word>> {
        nk_of(&self.fvk(ps)?)
    }

    fn ak(&self, ps: &[u8]) -> Result<Zeroizing<Word>> {
        Ok(Zeroizing::new(h2(tag::AK, &*self.ask(ps)?, &[0; 32])?))
    }

    /// The incoming key `o = hash2(IVK, ak, nk)`.
    fn o(&self, ps: &[u8]) -> Result<Zeroizing<Word>> {
        o_of(&*self.ak(ps)?, &*self.nk(ps)?)
    }

    /// `d_0` over `ivkSeed`, `d_k` (k ≥ 1) over `ivkSeed_v`.
    fn diversifier(&self, ps: &[u8], version: u64, k: u32) -> Result<Zeroizing<Word>> {
        let branch = if k == 0 {
            self.ivk_seed(ps)?
        } else {
            self.ivk_seed_v(ps, version)?
        };
        diversifier_of(&branch, k)
    }

    /// The own address `a_0` (`k = 0`, no version), or receiving address `k ≥ 1` of payment KEM version `version`:
    /// public (a leaf's owner, a request's address). `KeyRevoked` once the wallet was locked.
    pub fn address(&self, version: u64, k: u32) -> Result<Word> {
        self.with_seed(|ps| {
            h2(
                tag::OWNER,
                &*self.o(ps)?,
                &*self.diversifier(ps, version, k)?,
            )
        })
    }

    /// A deposit's `ρ` for `owner` (`< r`), `salt` the build's.
    fn rho(
        &self,
        ps: &[u8],
        source: u8,
        nonce: u64,
        salt: &[u8; 16],
        owner: &Word,
    ) -> Result<Zeroizing<Word>> {
        rho_of(
            &self.fvk(ps)?,
            &self.chain_uid,
            &self.token,
            source,
            nonce,
            salt,
            owner,
        )
    }

    /// A build's `ρ` and its salt: 16 fresh bytes of the OS generator, never reused by a rebuild (ZAP-0053).
    pub(crate) fn fresh_rho(
        &self,
        source: u8,
        nonce: u64,
        owner: &Word,
    ) -> Result<([u8; 16], Zeroizing<Word>)> {
        let mut salt = [0u8; 16];
        OsRng.try_fill_bytes(&mut salt).map_err(|_| Error::Rng)?;
        let rho = self.with_seed(|ps| self.rho(ps, source, nonce, &salt, owner))?;
        Ok((salt, rho))
    }

    /// `ρ′` under `LINEAGE` (`owner2` none), `ρ′_free` under `CREATOR` (`owner2` the change leaf's owner).
    fn rho_change(&self, ps: &[u8], nf: &Word, owner2: Option<&Word>) -> Result<Zeroizing<Word>> {
        rho_change_of(&self.fvk(ps)?, &self.chain_uid, &self.token, nf, owner2)
    }

    /// The creator memo key of `leaf` (ZAP-0055).
    fn creator_memo_key(&self, ps: &[u8], leaf: &Word) -> Result<Zeroizing<Vec<u8>>> {
        memo_key(&self.fvk(ps)?, &self.chain_uid, &self.token, leaf)
    }
}

/// A deposit's `ρ` under `fvkSeed` (ZAP-0053 "A deposit's `ρ`"; `owner < r`).
fn rho_of(
    fvk: &[u8],
    chain_uid: &Word,
    token: &[u8; 20],
    source: u8,
    nonce: u64,
    salt: &[u8; 16],
    owner: &Word,
) -> Result<Zeroizing<Word>> {
    canonical(owner)?;
    fs(
        fvk,
        &[
            b"SCAAS-ZAP-RHO-V1",
            chain_uid,
            token,
            &[source],
            &nonce.to_be_bytes(),
            salt,
            owner,
        ],
    )
}

/// `ρ′` (`owner2` none) or `ρ′_free` (`owner2` the change leaf's owner) under `fvkSeed`.
fn rho_change_of(
    fvk: &[u8],
    chain_uid: &Word,
    token: &[u8; 20],
    nf: &Word,
    owner2: Option<&Word>,
) -> Result<Zeroizing<Word>> {
    canonical(nf)?;
    owner2.map_or(Ok(()), canonical)?;
    let o2: &[u8] = owner2.map_or(&[], |o| o);
    fs(fvk, &[b"SCAAS-ZAP-CHANGE-V1", chain_uid, token, nf, o2])
}

/// `HKDF(fvkSeed, ∅, "SCAAS-ZAP-CREATOR-MEMO-V1" ‖ chainUid ‖ token ‖ Fr32be(leaf), 32)`.
fn memo_key(
    fvk: &[u8],
    chain_uid: &Word,
    token: &[u8; 20],
    leaf: &Word,
) -> Result<Zeroizing<Vec<u8>>> {
    canonical(leaf)?;
    hkdf32(
        fvk,
        &[],
        &[b"SCAAS-ZAP-CREATOR-MEMO-V1", chain_uid, token, leaf],
    )
}

/// Test-only entry points (feature `vectors`, never in a release build): they hand out secrets.
#[cfg(feature = "vectors")]
mod vectors {
    use super::*;

    fn word(b: &[u8]) -> Result<Word> {
        b.try_into().map_err(|_| Error::Argument)
    }

    /// One handle's seed branches and key chain (derivations.json `seeds`).
    #[derive(Debug, PartialEq, Eq)]
    pub struct PoolChain {
        pub pool_seed: Word,
        pub fvk_seed: Word,
        pub ivk_seed: Word,
        pub ask: Word,
        pub nk: Word,
        pub ak: Word,
        pub o: Word,
        pub d0: Word,
    }

    /// `F_s(info)`; with `first_zero` the first 64-byte draw replaced by zeros (derivations.json `fs`, `nk/redraw`).
    pub fn vectors_pool_fs(s: &[u8], info: &[u8], first_zero: bool) -> Result<Word> {
        let v = fs_with(info, |i| {
            if first_zero && i == info {
                Ok(Zeroizing::new(vec![0; 64]))
            } else {
                hkdf_sha256(s, &[], i, 64)
            }
        })?;
        Ok(*v)
    }

    impl ZetherPoolSpend {
        pub fn vectors_chain(&self) -> Result<PoolChain> {
            self.with_seed(|ps| {
                Ok(PoolChain {
                    pool_seed: word(ps)?,
                    fvk_seed: word(&self.fvk(ps)?)?,
                    ivk_seed: word(&self.ivk_seed(ps)?)?,
                    ask: *self.ask(ps)?,
                    nk: *self.nk(ps)?,
                    ak: *self.ak(ps)?,
                    o: *self.o(ps)?,
                    d0: *self.diversifier(ps, 0, 0)?,
                })
            })
        }
        pub fn vectors_ivk_seed_v(&self, version: u64) -> Result<Word> {
            self.with_seed(|ps| word(&self.ivk_seed_v(ps, version)?))
        }
        pub fn vectors_diversifier(&self, version: u64, k: u32) -> Result<Word> {
            self.with_seed(|ps| Ok(*self.diversifier(ps, version, k)?))
        }
        pub fn vectors_rho(
            &self,
            source: u8,
            nonce: u64,
            salt: &[u8; 16],
            owner: &Word,
        ) -> Result<Word> {
            self.with_seed(|ps| Ok(*self.rho(ps, source, nonce, salt, owner)?))
        }
        /// [`ZetherPoolSpend::fresh_rho`]'s salt and `ρ`.
        pub fn vectors_fresh_rho(
            &self,
            source: u8,
            nonce: u64,
            owner: &Word,
        ) -> Result<([u8; 16], Word)> {
            let (salt, rho) = self.fresh_rho(source, nonce, owner)?;
            Ok((salt, *rho))
        }
        pub fn vectors_rho_change(&self, nf: &Word, owner2: Option<&Word>) -> Result<Word> {
            self.with_seed(|ps| Ok(*self.rho_change(ps, nf, owner2)?))
        }
        pub fn vectors_creator_memo_key(&self, leaf: &Word) -> Result<Word> {
            self.with_seed(|ps| word(&self.creator_memo_key(ps, leaf)?))
        }
    }
}
#[cfg(feature = "vectors")]
pub use vectors::{vectors_pool_fs, PoolChain};
