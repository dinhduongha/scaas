// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! flutter_rust_bridge surface over `scaas_ua::wallet` and the Zether and PQZ facades (ua-rs-sign T13c, spec §9.1, §9.2, §10):
//! the Rust API, not the C ABI. Handles are frb opaque types (`UaWallet`, `UaKey`, `UaKemKey`, ...): Dart holds a reference,
//! never a secret; a key handle holds its wallet's store, a generation and a slot, so after `lock()` or the wallet's disposal it
//! answers `UAKeyRevoked`. The entry points without a handle are free functions, wrapped by the Dart facade
//! (`lib/src/wallet.dart`), which checks `abi_version` / `features`. Every secret, in or out, is a [`SecretBytes`]: Rust-owned
//! memory that Dart fills and reads in place through `dart:ffi`, never through frb's codec (whose transfer buffers are freed,
//! not zeroed). Errors are `UAError { code, reason }` with the vector files' codes ("UAKeyRevoked", ...), never an input.
//! UNAUDITED.
use crate::api::ua::{n as int, UAError};
use crate::frb_generated::RustAutoOpaque;
use flutter_rust_bridge::frb;
use scaas_ua::facade::pqz_pool as qpool;
use scaas_ua::facade::zether_pool::cmd as pool;
use scaas_ua::facade::{pqz as fpqz, zether as fzether};
use scaas_ua::wallet as uw;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex};

type R<T> = Result<T, UAError>;

/// The surface generation of this binding, in step with the C ABI's `SCAAS_UA_ABI_VERSION` (6, ua-rs-sign T12; 7, T26 A2-1; 8,
/// ICP T1; 9, MOK-0014).
const ABI_VERSION: u32 = 9;
const _: () = assert!(
    !scaas_ua::build::VECTORS,
    "ua-dart-frb must not build scaas-ua with feature `vectors`"
);
/// The PQZ facade's largest output (`SCAAS_UA_PQZ_OUT_MAX`); a call returns its whole JSON, never sized by a query.
const _: () = assert!(1_052_672 >= fpqz::OUT_MAX);

impl From<uw::Error> for UAError {
    fn from(e: uw::Error) -> Self {
        match e {
            uw::Error::Ua(e) => e.into(),
            // one name for a fault of the library in every binding (ua-c's status 10)
            uw::Error::InternalFault => UAError {
                code: "UAInternal".into(),
                reason: String::new(),
            },
            e => UAError {
                code: format!("UA{}", e.code()),
                reason: String::new(),
            },
        }
    }
}
fn arg() -> UAError {
    UAError {
        code: "UAArgument".into(),
        reason: String::new(),
    }
}

static LIVE: AtomicI64 = AtomicI64::new(0);
/// Counts the live handles (`live_handles`): a handle freed twice shows as a count below its start.
struct Live;
impl Live {
    fn new() -> Live {
        LIVE.fetch_add(1, Ordering::SeqCst);
        Live
    }
}
impl Drop for Live {
    fn drop(&mut self) {
        LIVE.fetch_sub(1, Ordering::SeqCst);
    }
}

#[frb(opaque)]
pub struct UaWallet(uw::Wallet, Live);
enum KeyInner {
    Ua(uw::UaKey),
    Native(uw::NativeKey),
}
/// A UA or native key handle.
#[frb(opaque)]
pub struct UaKey(Arc<KeyInner>, Live);
/// The keys of a UASig request, by position.
#[frb(opaque)]
pub struct UaKeyList(Vec<Arc<KeyInner>>);
#[frb(opaque)]
pub struct UaKemKey(uw::KemKeyPair, Live);
/// A device-link session; `wallet_from_link` consumes it (later calls: `UAKeyRevoked`).
#[frb(opaque)]
pub struct UaLinkSession(Mutex<Option<uw::LinkSession>>, Live);
/// The recovery phrase of `wallet_generate`: reveal once, challenge, verify, take.
#[frb(opaque)]
pub struct UaSeedBackup(Mutex<uw::SeedBackup>, Live);
#[frb(opaque)]
pub struct UaZetherKey(Arc<fzether::ZetherKey>, Live);
#[frb(opaque)]
pub struct UaPqzKey(Arc<fpqz::PqzKey>, Live);

// --- secrets ---------------------------------------------------------------------------------------------------------------

/// A secret in Rust-owned memory: ua-rs's `SecretBytes` (scaas-sdk plan T2a: the one implementation, lifted from here), whole
/// 16 KiB page-aligned blocks of its own, allocated once at their final size and never moved, locked in RAM and no-dump best
/// effort, zeroed on drop. Dart writes an input and reads an output in place (`addr`, `size`, `dart:ffi`), never through frb's
/// codec. `SecretBytes.take(src)` (Dart) allocates, writes and zeroes `src`; `dispose()` drops this side.
#[frb(
    opaque,
    dart_code = "
import 'dart:ffi' as ffi;

  /// A new secret holding [src], written in place (no codec copy); [src] is zeroed afterwards, whatever the outcome. Native
  /// targets only: this package imports `dart:ffi` and does not build for the web.
  static SecretBytes take(Uint8List src) {
    try {
      final s = secretAlloc(len: src.length);
      ffi.Pointer<ffi.Uint8>.fromAddress(s.addr().toInt()).asTypedList(src.length).setAll(0, src);
      return s;
    } finally {
      src.fillRange(0, src.length, 0);
    }
  }

  /// A view of [s] in Rust memory, no copy; valid until [s] is disposed (a view kept past that reads freed memory). The view
  /// keeps [s] reachable (an Expando entry), so the GC never drops the handle, and with it the block, under a live view (T21 L55).
  static Uint8List view(SecretBytes s) {
    final v = ffi.Pointer<ffi.Uint8>.fromAddress(s.addr().toInt()).asTypedList(s.size());
    _views[v] = s;
    return v;
  }

  static final _views = Expando<SecretBytes>();
"
)]
pub struct SecretBytes(uw::SecretBytes);
impl SecretBytes {
    fn alloc(len: usize) -> R<SecretBytes> {
        Ok(SecretBytes(uw::SecretBytes::new(len)?))
    }
    fn get(&self) -> &[u8] {
        // SAFETY: ua-rs's blocks stay at `addr` for the secret's life, `len` bytes initialised; they are freed only by its
        // `dispose` or drop, which this wrapper reaches only through its own drop (it never hands out the registry id), so not
        // while `&self` is borrowed
        unsafe { std::slice::from_raw_parts(self.0.addr() as *const u8, self.0.len()) }
    }
    fn get_mut(&mut self) -> &mut [u8] {
        // SAFETY: as in `get`, borrowed mutably through `self`
        unsafe { std::slice::from_raw_parts_mut(self.0.addr() as *mut u8, self.0.len()) }
    }
    /// The address of the first byte, for Dart's in-place write or read; the same for the buffer's life.
    #[frb(sync)]
    pub fn addr(&mut self) -> usize {
        self.0.addr()
    }
    /// The secret's length in bytes.
    #[frb(sync)]
    pub fn size(&self) -> u32 {
        u32::try_from(self.0.len()).unwrap_or(u32::MAX)
    }
}
/// A new secret of `len` zero bytes (`UAArgument` above 16 MiB); Dart's `SecretBytes.take` fills it.
#[frb(sync)]
pub fn secret_alloc(len: i64) -> R<SecretBytes> {
    SecretBytes::alloc(int(len)?)
}
/// A secret output: a copy of `b` (its `Zeroizing` source in ua-rs wipes itself).
fn out(b: &[u8]) -> R<SecretBytes> {
    let mut s = SecretBytes::alloc(b.len())?;
    s.get_mut().copy_from_slice(b);
    Ok(s)
}

/// The arena's protection now (spec §8.2); all 0 while locked.
pub struct UaMemoryProtection {
    pub chunks: u32,
    pub locked: u32,
    pub no_dump: u32,
}
/// A recipient of `backup_seal`: the KEM key `kem_pk` of record `version` of the UA of (`kind`, `key_data`); with `ephemeral`,
/// an ephemeral key (kind, key data and version unread).
pub struct UaRecipient {
    pub kind: u16,
    pub key_data: Vec<u8>,
    pub version: u64,
    pub kem_pk: Vec<u8>,
    pub ephemeral: bool,
}
/// A seal's named fields (version and scheme 1).
pub struct UaSealed {
    pub mlkem_ct: Vec<u8>,
    pub x25519_eph: Vec<u8>,
    pub ciphertext: Vec<u8>,
}
/// `kem_encaps`: `ss` is the shared secret.
#[frb(non_opaque)]
pub struct UaEncapsulated {
    pub mlkem_ct: Vec<u8>,
    pub x25519_eph: Vec<u8>,
    pub ss: SecretBytes,
}

// --- load ------------------------------------------------------------------------------------------------------------------

#[frb(sync)]
pub fn abi_version() -> u32 {
    ABI_VERSION
}
/// The bits of `scaas_ua_features()` (ua-c), from scaas-ua's own `cfg`.
#[frb(sync)]
pub fn features() -> u64 {
    use scaas_ua::build as b;
    let on = |x: bool, bit: u32| if x { 1u64 << bit } else { 0 };
    on(b::WALLET, 0)
        | on(b::PQ, 1)
        | on(b::FALCON, 2)
        | on(b::ZETHER, 3)
        | on(b::PQZ, 4)
        | b::PQZ_SETS
            .iter()
            .zip(5..)
            .fold(0, |a, (x, bit)| a | on(*x, bit))
        | on(b::MLOCK, 10)
        | on(b::VECTORS, 11)
}
/// Handles alive now (a test of "freed exactly once").
#[frb(sync)]
pub fn live_handles() -> i64 {
    LIVE.load(Ordering::SeqCst)
}

// --- helpers ---------------------------------------------------------------------------------------------------------------

fn text(b: &[u8]) -> R<&str> {
    std::str::from_utf8(b).map_err(|_| arg())
}
fn a<const N: usize>(b: &[u8]) -> R<[u8; N]> {
    b.try_into().map_err(|_| arg())
}
fn network(name: &str) -> R<uw::Network> {
    uw::Network::from_name(name).ok_or_else(arg)
}
/// Exactly one unlock secret: the PRF secret first when both are given (clientkeys `dekFrom`); neither is `UAArgument`.
/// An optional secret: frb takes no `Option<&T>`, so the handle itself (shared, not consumed), read under its lock.
type Secret = RustAutoOpaque<SecretBytes>;
fn read(s: &Option<Secret>) -> Option<impl std::ops::Deref<Target = SecretBytes> + '_> {
    s.as_ref().map(|s| s.blocking_read())
}
fn unlock<'a>(
    vault_passphrase: Option<&'a SecretBytes>,
    prf32: Option<&'a SecretBytes>,
) -> R<uw::Unlock<'a>> {
    if let Some(p) = prf32 {
        return Ok(uw::Unlock::Prf(p.get().try_into().map_err(|_| arg())?));
    }
    Ok(uw::Unlock::VaultPassphrase(text(
        vault_passphrase.ok_or_else(arg)?.get(),
    )?))
}
fn key(k: KeyInner) -> UaKey {
    UaKey(Arc::new(k), Live::new())
}
fn container(json: &str) -> R<uw::SealedContainer> {
    Ok(uw::SealedContainer::from_json(json.as_bytes())?)
}
/// The opener's JSON inputs: `members_json` / `accepted_json` / `current_json` null = none / no lookup / no `msig` updated.
struct Opening {
    expect: uw::ContainerExpectJson,
    members: uw::MembersJson,
    accepted: Option<uw::AcceptedJson>,
    current: uw::CurrentJson,
}
impl Opening {
    fn read(
        expect_json: &str,
        members_json: Option<String>,
        accepted_json: Option<String>,
        current_json: Option<String>,
    ) -> R<Opening> {
        let members = match members_json {
            Some(m) => uw::MembersJson::from_json(m.as_bytes())?,
            None => uw::MembersJson::default(),
        };
        let accepted = accepted_json
            .map(|a| uw::AcceptedJson::from_json(a.as_bytes()))
            .transpose()?;
        let current = match current_json {
            Some(c) => uw::CurrentJson::from_json(c.as_bytes())?,
            None => uw::CurrentJson::default(),
        };
        Ok(Opening {
            expect: uw::ContainerExpectJson::from_json(expect_json.as_bytes())?,
            members,
            accepted,
            current,
        })
    }
    fn with<T>(
        &self,
        f: impl FnOnce(
            &uw::ContainerExpect,
            &scaas_ua::ua_portable::Members,
            &scaas_ua::ua_portable::Current,
            Option<&scaas_ua::ua_portable::Accepted>,
        ) -> T,
    ) -> T {
        let members = |id: [u8; 32]| self.members.lookup(id);
        let current = |id: [u8; 32]| self.current.lookup(id);
        let accepted =
            |id: [u8; 32], i: u16| self.accepted.as_ref().is_some_and(|a| a.accepted(id, i));
        f(
            &self.expect.get(),
            &members,
            &current,
            self.accepted
                .as_ref()
                .map(|_| &accepted as &scaas_ua::ua_portable::Accepted),
        )
    }
}

// --- entry points: the Dart facade checks the load -----------------------------------------------------------------------

/// ua-rs-native: every network name in the C ABI's order (clientkeys `NETWORKS`, then `NATIVE_NETWORKS`).
#[frb(sync)]
pub fn native_networks() -> Vec<String> {
    uw::Network::all()
        .iter()
        .map(|n| n.name().to_string())
        .collect()
}
pub fn wallet_generate() -> R<(UaWallet, UaSeedBackup)> {
    let (w, b) = uw::Wallet::generate()?;
    Ok((
        UaWallet(w, Live::new()),
        UaSeedBackup(Mutex::new(b), Live::new()),
    ))
}
pub fn wallet_from_mnemonic(words: &SecretBytes, bip39_passphrase: &SecretBytes) -> R<UaWallet> {
    Ok(UaWallet(
        uw::Wallet::from_mnemonic(text(words.get())?, text(bip39_passphrase.get())?)?,
        Live::new(),
    ))
}
/// Exactly one of `vault_passphrase` / `prf32` (null = absent; both: the PRF secret, the passphrase not tried).
pub fn wallet_open_vault(
    vault_json: String,
    vault_passphrase: Option<Secret>,
    prf32: Option<Secret>,
    bip39_passphrase: &SecretBytes,
) -> R<UaWallet> {
    let (vp, prf, v) = (
        read(&vault_passphrase),
        read(&prf32),
        uw::Vault::from_json(vault_json.as_bytes())?,
    );
    Ok(UaWallet(
        uw::Wallet::open_vault(
            &v,
            unlock(vp.as_deref(), prf.as_deref())?,
            text(bip39_passphrase.get())?,
        )?,
        Live::new(),
    ))
}
pub fn wallet_unlock(
    w: &UaWallet,
    vault_json: String,
    vault_passphrase: Option<Secret>,
    prf32: Option<Secret>,
    bip39_passphrase: &SecretBytes,
) -> R<()> {
    let (vp, prf, v) = (
        read(&vault_passphrase),
        read(&prf32),
        uw::Vault::from_json(vault_json.as_bytes())?,
    );
    Ok(w.0.unlock(
        &v,
        unlock(vp.as_deref(), prf.as_deref())?,
        text(bip39_passphrase.get())?,
    )?)
}
pub fn wallet_seal_vault(w: &UaWallet, vault_passphrase: &SecretBytes) -> R<String> {
    Ok(w.0
        .seal_vault(text(vault_passphrase.get())?, None)?
        .to_json())
}
pub fn wallet_import_native_key(
    w: &UaWallet,
    network_name: String,
    secret_key: &SecretBytes,
) -> R<UaKey> {
    Ok(key(KeyInner::Native(w.0.import_native_key(
        network(&network_name)?,
        secret_key.get(),
    )?)))
}
pub fn wallet_seal_label_vault(
    w: &UaWallet,
    label: String,
    vault_passphrase: &SecretBytes,
) -> R<String> {
    Ok(w.0
        .seal_label_vault(&label, text(vault_passphrase.get())?, None)?
        .to_json())
}
pub fn wallet_open_label_vault(
    w: &UaWallet,
    vault_json: String,
    vault_passphrase: Option<Secret>,
    prf32: Option<Secret>,
) -> R<()> {
    let (vp, prf, v) = (
        read(&vault_passphrase),
        read(&prf32),
        uw::Vault::from_json(vault_json.as_bytes())?,
    );
    Ok(w.0.open_label_vault(&v, unlock(vp.as_deref(), prf.as_deref())?)?)
}
#[allow(clippy::too_many_arguments)]
fn restore(
    kk: &UaKemKey,
    container_json: String,
    expect_json: String,
    members_json: Option<String>,
    accepted_json: Option<String>,
    current_json: Option<String>,
    current: Option<&UaWallet>,
    rollback: Option<uw::AllowRollback>,
    bip39_passphrase: &SecretBytes,
) -> R<Option<UaWallet>> {
    let (c, o) = (
        container(&container_json)?,
        Opening::read(&expect_json, members_json, accepted_json, current_json)?,
    );
    let pass = text(bip39_passphrase.get())?;
    let w = o.with(|e, m, x, acc| {
        uw::Wallet::restore_backup(
            &kk.0,
            &c,
            e,
            m,
            x,
            acc,
            current.map(|w| &w.0),
            rollback,
            pass,
        )
    })?;
    Ok(w.map(|w| UaWallet(w, Live::new())))
}
/// The wallet of a backup container (`None`: an equal generation installed nothing). `members_json` / `accepted_json` /
/// `current_json` (`{"<msig id>": {msig, enabled}}`, an updated `msig`'s current structure, CTR-UA-0044) null = none.
pub fn wallet_restore_backup(
    kk: &UaKemKey,
    container_json: String,
    expect_json: String,
    members_json: Option<String>,
    accepted_json: Option<String>,
    current_json: Option<String>,
    bip39_passphrase: &SecretBytes,
) -> R<Option<UaWallet>> {
    restore(
        kk,
        container_json,
        expect_json,
        members_json,
        accepted_json,
        current_json,
        None,
        None,
        bip39_passphrase,
    )
}
/// As `wallet_restore_backup` over the wallet `current` holds (an older generation: `UABackupRollback`).
#[allow(clippy::too_many_arguments)]
pub fn wallet_restore_backup_over(
    current: &UaWallet,
    kk: &UaKemKey,
    container_json: String,
    expect_json: String,
    members_json: Option<String>,
    accepted_json: Option<String>,
    current_json: Option<String>,
    bip39_passphrase: &SecretBytes,
) -> R<Option<UaWallet>> {
    restore(
        kk,
        container_json,
        expect_json,
        members_json,
        accepted_json,
        current_json,
        Some(current),
        None,
        bip39_passphrase,
    )
}
/// The rollback, by its own name.
#[allow(clippy::too_many_arguments)]
pub fn wallet_restore_backup_rollback(
    current: &UaWallet,
    kk: &UaKemKey,
    container_json: String,
    expect_json: String,
    members_json: Option<String>,
    accepted_json: Option<String>,
    current_json: Option<String>,
    bip39_passphrase: &SecretBytes,
) -> R<Option<UaWallet>> {
    let allow = Some(uw::AllowRollback);
    restore(
        kk,
        container_json,
        expect_json,
        members_json,
        accepted_json,
        current_json,
        Some(current),
        allow,
        bip39_passphrase,
    )
}
pub fn wallet_from_link(
    session: &UaLinkSession,
    container_json: String,
    expect_json: String,
    members_json: Option<String>,
    accepted_json: Option<String>,
    current_json: Option<String>,
    bip39_passphrase: &SecretBytes,
) -> R<UaWallet> {
    let (c, o) = (
        container(&container_json)?,
        Opening::read(&expect_json, members_json, accepted_json, current_json)?,
    );
    let pass = text(bip39_passphrase.get())?;
    let taken = session
        .0
        .lock()
        .map_err(|_| arg())?
        .take()
        .ok_or_else(|| UAError {
            code: "UAKeyRevoked".into(),
            reason: String::new(),
        })?;
    let w = o.with(|e, m, x, acc| uw::Wallet::from_link(taken, &c, e, m, x, acc, pass))?;
    Ok(UaWallet(w, Live::new()))
}
/// Whether `answers` are the words at the challenged positions, in order (the call consumes them).
pub fn seed_backup_verify(b: &UaSeedBackup, answers: Vec<SecretBytes>) -> R<bool> {
    let words = answers
        .iter()
        .map(|a| text(a.get()))
        .collect::<R<Vec<&str>>>()?;
    Ok(b.0.lock().map_err(|_| arg())?.verify(&words)?)
}
pub fn vault_needs_rewrap(vault_json: String) -> R<bool> {
    Ok(uw::Vault::from_json(vault_json.as_bytes())?.needs_rewrap())
}
pub fn vault_rewrap_pin(
    vault_json: String,
    old_passphrase: &SecretBytes,
    new_passphrase: &SecretBytes,
) -> R<String> {
    let (o, n) = (text(old_passphrase.get())?, text(new_passphrase.get())?);
    Ok(uw::Vault::from_json(vault_json.as_bytes())?
        .rewrap_pin(o, n)?
        .to_json())
}
pub fn vault_enable_prf(
    vault_json: String,
    vault_passphrase: &SecretBytes,
    prf32: &SecretBytes,
    credential_id: String,
    salt: Vec<u8>,
) -> R<String> {
    let output: &[u8; 32] = prf32.get().try_into().map_err(|_| arg())?;
    let env = uw::PrfEnvelope {
        output,
        credential_id: &credential_id,
        salt: &salt,
    };
    Ok(uw::Vault::from_json(vault_json.as_bytes())?
        .enable_prf(text(vault_passphrase.get())?, &env)?
        .to_json())
}
/// One container JSON per recipient; raises the backup generation once. (A free function: the Dart facade refuses a version
/// outside u64 before frb's 64-bit encoding wraps it.)
pub fn wallet_backup_seal(
    w: &UaWallet,
    sender: &UaKey,
    recipients: Vec<UaRecipient>,
) -> R<Vec<String>> {
    let rs = recipients
        .iter()
        .map(|r| {
            if r.ephemeral {
                Ok(uw::Recipient::ephemeral(&r.kem_pk))
            } else {
                uw::Recipient::ua(r.kind, &r.key_data, r.version, &r.kem_pk)
            }
        })
        .collect::<uw::Result<Vec<_>>>()?;
    Ok(w.0
        .backup_seal(sender.ua()?, &rs)?
        .iter()
        .map(uw::SealedContainer::to_json)
        .collect())
}
/// The UA's KEM key of record `version` (a free function for the same reason).
pub fn key_kem_key(k: &UaKey, version: u64) -> R<UaKemKey> {
    Ok(UaKemKey(k.ua()?.kem_key(version)?, Live::new()))
}
pub fn kem_ephemeral() -> R<UaKemKey> {
    Ok(UaKemKey(uw::KemKeyPair::generate_ephemeral()?, Live::new()))
}
pub fn kem_encaps(kem_pk: Vec<u8>) -> R<UaEncapsulated> {
    let (ct, e, ss) = uw::kem_encaps(&kem_pk)?;
    Ok(UaEncapsulated {
        mlkem_ct: ct,
        x25519_eph: e.to_vec(),
        ss: out(&*ss)?,
    })
}
/// A seal to `kem_pk` (authenticates no sender).
pub fn seal(kem_pk: Vec<u8>, purpose: String, aad: Vec<u8>, pt: &SecretBytes) -> R<UaSealed> {
    let s = uw::seal(&kem_pk, &purpose, &aad, pt.get())?;
    Ok(UaSealed {
        mlkem_ct: s.mlkem_ct,
        x25519_eph: s.x25519_eph.to_vec(),
        ciphertext: s.ciphertext,
    })
}
pub fn link_session_new() -> R<UaLinkSession> {
    Ok(UaLinkSession(
        Mutex::new(Some(uw::LinkSession::new()?)),
        Live::new(),
    ))
}
pub fn key_list_new() -> UaKeyList {
    UaKeyList(Vec::new())
}
/// The UASig builder: `request_json` as ua-c's `scaas_ua_uasig`, keys by position in `keys`.
pub fn uasig(request_json: String, keys: &UaKeyList) -> R<String> {
    let req = uw::UaSigRequest::from_json(request_json.as_bytes())?;
    let ks: Vec<&dyn uw::Signer> = keys.0.iter().map(|k| signer(k)).collect();
    Ok(scaas_ua::json::uasig_json(&req.sign(&ks)?))
}
fn signer(k: &KeyInner) -> &dyn uw::Signer {
    match k {
        KeyInner::Ua(u) => u,
        KeyInner::Native(n) => n,
    }
}
fn alg(x: u32) -> R<uw::Alg> {
    match x {
        1 => Ok(uw::Alg::Aes256Gcm),
        2 => Ok(uw::Alg::Aes256GcmSiv),
        _ => Err(arg()),
    }
}
fn k32(k: &SecretBytes) -> R<&[u8; 32]> {
    k.get().try_into().map_err(|_| arg())
}
/// `alg` 1 = AES-256-GCM, 2 = AES-256-GCM-SIV; `pt` the plaintext.
pub fn aead_seal(
    alg_id: i64,
    key32: &SecretBytes,
    nonce12: Vec<u8>,
    aad: Vec<u8>,
    pt: &SecretBytes,
) -> R<Vec<u8>> {
    Ok(uw::aead_seal(
        alg(int(alg_id)?)?,
        k32(key32)?,
        &a(&nonce12)?,
        &aad,
        pt.get(),
    )?)
}
/// The plaintext of `data`.
pub fn aead_open(
    alg_id: i64,
    key32: &SecretBytes,
    nonce12: Vec<u8>,
    aad: Vec<u8>,
    data: Vec<u8>,
) -> R<SecretBytes> {
    out(&uw::aead_open(
        alg(int(alg_id)?)?,
        k32(key32)?,
        &a(&nonce12)?,
        &aad,
        &data,
    )?)
}
/// The output keying material.
pub fn hkdf_sha256(ikm: &SecretBytes, salt: Vec<u8>, info: Vec<u8>, len: i64) -> R<SecretBytes> {
    out(&uw::hkdf_sha256(ikm.get(), &salt, &info, int(len)?)?)
}
/// The MAC (not a secret).
pub fn hmac_sha256(key_bytes: &SecretBytes, data: Vec<u8>) -> Vec<u8> {
    uw::hmac_sha256(key_bytes.get(), &data).to_vec()
}
pub fn webauthn_challenge(purpose: Vec<u8>, digest: Vec<u8>) -> R<Vec<u8>> {
    Ok(uw::webauthn_challenge(&a(&purpose)?, &a(&digest)?)?.to_vec())
}
pub fn webauthn_assertion(
    key_data: Vec<u8>,
    expected_challenge: Vec<u8>,
    auth_data: Vec<u8>,
    client_data_json: Vec<u8>,
    r: Vec<u8>,
    s: Vec<u8>,
) -> R<Vec<u8>> {
    Ok(uw::webauthn_assertion(
        &key_data,
        &a(&expected_challenge)?,
        &auth_data,
        &client_data_json,
        &a(&r)?,
        &a(&s)?,
    )?)
}
/// `{set, pkLen, pqzlId, pqzhId}` of this build.
pub fn pqz_set() -> String {
    fpqz::pqz_set().to_json()
}
/// `checkProven` (no-oracle spec §4.14.8): an MPC quorum member's keyless check before a partial, no handle; `{parts, sum}`.
pub fn pqz_check(request_json: String) -> R<String> {
    Ok(fpqz::check_proven(request_json.as_bytes())?)
}
pub fn pqz_check_set(deployed_json: String) -> R<()> {
    Ok(fpqz::check_set(&fpqz::PqzSet::from_json(
        deployed_json.as_bytes(),
    )?)?)
}

// --- handle methods (public data and calls on a handle; no secret input) --------------------------------------------------

impl UaWallet {
    #[frb(sync)]
    pub fn lock(&self) {
        self.0.lock();
    }
    #[frb(sync)]
    pub fn memory_protection(&self) -> UaMemoryProtection {
        let m = self.0.memory_protection();
        let c = |n: usize| u32::try_from(n).unwrap_or(u32::MAX);
        UaMemoryProtection {
            chunks: c(m.chunks),
            locked: c(m.locked),
            no_dump: c(m.no_dump),
        }
    }
    pub fn ua_key(&self, kind: i64, account: i64, index: i64) -> R<UaKey> {
        Ok(key(KeyInner::Ua(self.0.ua_key(
            int(kind)?,
            int(account)?,
            int(index)?,
        )?)))
    }
    /// `network_name` the clientkeys name (`evm`, `hedera_ecdsa`, ...); `coin_type` null = the network's own.
    pub fn native_key(&self, network_name: String, index: i64, coin_type: Option<i64>) -> R<UaKey> {
        Ok(key(KeyInner::Native(self.0.native_key(
            network(&network_name)?,
            int(index)?,
            coin_type.map(int).transpose()?,
        )?)))
    }
    /// Bitcoin key `index` of chain `change` (0 receive, 1 change); `coin_type` null, 0 or 1 (ua-rs-native).
    pub fn bitcoin_key(
        &self,
        network_name: String,
        coin_type: Option<i64>,
        change: i64,
        index: i64,
    ) -> R<UaKey> {
        Ok(key(KeyInner::Native(self.0.bitcoin_key(
            network(&network_name)?,
            coin_type.map(int).transpose()?,
            int(change)?,
            int(index)?,
        )?)))
    }
    /// The Polkadot key of the junction path `path` ("" the bare account; ua-rs-native).
    pub fn polkadot_key(&self, path: String) -> R<UaKey> {
        Ok(key(KeyInner::Native(self.0.polkadot_key(&path)?)))
    }
    pub fn imported_key(&self, network_name: String, n: i64) -> R<UaKey> {
        Ok(key(KeyInner::Native(
            self.0.imported_key(network(&network_name)?, int(n)?)?,
        )))
    }
    /// T20c (owner 2026-11-08): the UA of imported key `n`, `kind` the derived kind of its own scheme (0x0108 secp256k1, 0x0102
    /// ed25519), any other `UAArgument`; a UA key (`sign_ua` / `sign_member`), no KEM key, never a backup or link sender.
    pub fn imported_ua_key(&self, network_name: String, n: i64, kind: i64) -> R<UaKey> {
        Ok(key(KeyInner::Ua(self.0.imported_ua_key(
            network(&network_name)?,
            int(n)?,
            int(kind)?,
        )?)))
    }
    #[frb(sync)]
    pub fn manifest_json(&self) -> String {
        self.0.manifest().to_json()
    }
    /// JSON `[{index, ua}]`.
    pub fn discover_candidates(&self, kind: i64, account: i64, gap: i64) -> R<String> {
        let hex = |u: &[u8; 32]| {
            u.iter()
                .fold(String::from("0x"), |s, b| s + &format!("{b:02x}"))
        };
        let rows: Vec<String> = self
            .0
            .discover_candidates(int(kind)?, int(account)?, int(gap)?)?
            .iter()
            .map(|(i, u)| format!("{{\"index\":{i},\"ua\":\"{}\"}}", hex(u)))
            .collect();
        Ok(format!("[{}]", rows.join(",")))
    }
    pub fn link_seal(
        &self,
        sender: &UaKey,
        session_kem_pk: Vec<u8>,
        short_code: String,
    ) -> R<String> {
        Ok(self
            .0
            .link_seal(sender.ua()?, &session_kem_pk, &short_code)?
            .to_json())
    }
    pub fn zether_key(&self, coin: i64, account: i64, key_use: i64) -> R<UaZetherKey> {
        Ok(UaZetherKey(
            Arc::new(
                self.0
                    .zether_key(int(coin)?, int(account)?, int(key_use)?)?,
            ),
            Live::new(),
        ))
    }
    pub fn pqz_key(&self, account: i64, index: i64) -> R<UaPqzKey> {
        Ok(UaPqzKey(
            Arc::new(self.0.pqz_key(int(account)?, int(index)?)?),
            Live::new(),
        ))
    }
    /// The PQZ leaf `seed32`: the explicit export (spec §8.4).
    pub fn export_pqz_leaf_raw(&self, account: i64, index: i64) -> R<SecretBytes> {
        out(&*self
            .0
            .export_pqz_leaf_raw(int(account)?, int(index)?, fpqz::AllowSecretExport)?)
    }
}
/// Group 3g (T15o): the PQZ key of `account` / `index` at key `version` (0 the info without a suffix, v >= 1 with be64(v)). A free
/// function, as [`key_kem_key`]: the Dart facade refuses a version outside u64 before frb's 64-bit encoding wraps it (T21 L54).
pub fn wallet_pqz_key_version(w: &UaWallet, account: i64, index: i64, version: u64) -> R<UaPqzKey> {
    Ok(UaPqzKey(
        Arc::new(w.0.pqz_key_version(int(account)?, int(index)?, version)?),
        Live::new(),
    ))
}
/// P6h (3), CLI-SGN-0055 (clientkeys `sealPqKey`): the PQZ leaf of `account` / `index` / `version` sealed as a vault v2 JSON of
/// label `pqz:registry:<account>:<index>:<version>`; a free function for the same reason.
pub fn wallet_seal_pq_key(
    w: &UaWallet,
    account: i64,
    index: i64,
    version: u64,
    vault_passphrase: &SecretBytes,
) -> R<String> {
    Ok(w.0
        .seal_pq_key(
            int(account)?,
            int(index)?,
            version,
            text(vault_passphrase.get())?,
            None,
        )?
        .to_json())
}
/// P6h (3), CLI-SGN-0055 (clientkeys `openPqKey`): the PQZ key of a leaf vault, with no wallet; every refusal of the vault is
/// `UAVaultOpen`.
pub fn pqz_open_leaf(
    vault_json: String,
    vault_passphrase: Option<Secret>,
    prf32: Option<Secret>,
    account: i64,
    index: i64,
    version: u64,
) -> R<UaPqzKey> {
    let (vp, prf) = (read(&vault_passphrase), read(&prf32));
    Ok(UaPqzKey(
        Arc::new(fpqz::PqzKey::open_leaf(
            vault_json.as_bytes(),
            unlock(vp.as_deref(), prf.as_deref())?,
            int(account)?,
            int(index)?,
            version,
        )?),
        Live::new(),
    ))
}
/// The PQZ leaf `seed32` of a key version: the explicit export (spec §8.4); a free function for the same reason.
pub fn wallet_export_pqz_leaf_raw_version(
    w: &UaWallet,
    account: i64,
    index: i64,
    version: u64,
) -> R<SecretBytes> {
    out(&*w.0.export_pqz_leaf_raw_version(
        int(account)?,
        int(index)?,
        version,
        fpqz::AllowSecretExport,
    )?)
}

impl UaSeedBackup {
    /// The words, once.
    pub fn reveal(&self) -> R<SecretBytes> {
        out(self.0.lock().map_err(|_| arg())?.reveal()?.as_bytes())
    }
    /// Three 1-based positions to ask.
    pub fn challenge(&self) -> R<Vec<u32>> {
        let p = self.0.lock().map_err(|_| arg())?.challenge()?;
        Ok(p.iter()
            .map(|i| u32::try_from(*i).unwrap_or(u32::MAX))
            .collect())
    }
    /// The entropy, once confirmed; null before that and after the first call.
    pub fn take(&self) -> R<Option<SecretBytes>> {
        self.0
            .lock()
            .map_err(|_| arg())?
            .take()
            .map(|e| out(&e))
            .transpose()
    }
}

impl UaKey {
    fn ua(&self) -> R<&uw::UaKey> {
        match &*self.0 {
            KeyInner::Ua(u) => Ok(u),
            KeyInner::Native(_) => Err(arg()),
        }
    }
    fn native(&self) -> R<&uw::NativeKey> {
        match &*self.0 {
            KeyInner::Native(n) => Ok(n),
            KeyInner::Ua(_) => Err(arg()),
        }
    }
    #[frb(sync)]
    pub fn is_ua(&self) -> bool {
        matches!(&*self.0, KeyInner::Ua(_))
    }
    /// A UA key's kind; 0 for a native key.
    #[frb(sync)]
    pub fn kind(&self) -> u16 {
        self.ua().map_or(0, uw::UaKey::kind)
    }
    /// A UA key's key data, a native key's public key.
    #[frb(sync)]
    pub fn key_data(&self) -> Vec<u8> {
        match &*self.0 {
            KeyInner::Ua(u) => u.key_data(),
            KeyInner::Native(n) => n.public_key(),
        }
    }
    #[frb(sync)]
    pub fn ua_id(&self) -> R<Vec<u8>> {
        self.ua()?.ua().map(|u| u.to_vec()).ok_or_else(arg)
    }
    /// "" for a UA key.
    #[frb(sync)]
    pub fn network_name(&self) -> String {
        self.native()
            .map(|n| n.network().name().to_string())
            .unwrap_or_default()
    }
    #[frb(sync)]
    pub fn address(&self) -> R<String> {
        self.native()?.address().ok_or_else(arg)
    }
    pub fn sign_ua(&self, purpose: Vec<u8>, digest: Vec<u8>) -> R<Vec<u8>> {
        Ok(self.ua()?.sign_ua(&a(&purpose)?, &a(&digest)?)?)
    }
    pub fn sign_member(&self, structure_ua: Vec<u8>, structure_ua_msg: Vec<u8>) -> R<Vec<u8>> {
        Ok(self
            .ua()?
            .sign_member(&a(&structure_ua)?, &a(&structure_ua_msg)?)?)
    }
    /// A bls12381-multi member key (0x0121): its partial (128 B) over `ua_msg` for the group `key_data` (d) listing it.
    pub fn sign_bls_multi(&self, key_data: Vec<u8>, ua_msg: Vec<u8>) -> R<Vec<u8>> {
        Ok(self.ua()?.sign_bls_multi(&key_data, &a(&ua_msg)?)?)
    }
    /// A bls12381-multi member key (0x0121): its PoP part (128 B) for the group `key_data` (d) listing it.
    pub fn sign_bls_multi_pop(&self, key_data: Vec<u8>) -> R<Vec<u8>> {
        Ok(self.ua()?.sign_bls_multi_pop(&key_data)?)
    }
    /// Typed data through the signing policy (`expect_json`: what the user confirmed, spec §5.4).
    pub fn sign_typed(&self, typed_data_json: String, expect_json: String) -> R<Vec<u8>> {
        let td = uw::TypedData::from_json(typed_data_json.as_bytes())?;
        Ok(self
            .native()?
            .sign_typed(&td, uw::Expect::from_json(expect_json.as_bytes())?)?)
    }
    /// Any typed data, as supplied (the explicit opt-in of `AllowAnyTypedData`).
    pub fn sign_typed_any(&self, typed_data_json: String) -> R<Vec<u8>> {
        let td = uw::TypedData::from_json(typed_data_json.as_bytes())?;
        Ok(self
            .native()?
            .sign_typed(&td, uw::Expect::Any(uw::AllowAnyTypedData))?)
    }
    /// The raw transaction.
    pub fn sign_transaction(&self, tx_json: String) -> R<Vec<u8>> {
        Ok(self
            .native()?
            .sign_transaction(&uw::EvmTx::from_json(tx_json.as_bytes())?)?
            .raw)
    }
    pub fn sign_key_proof(&self, challenge: Vec<u8>) -> R<Vec<u8>> {
        Ok(self.native()?.sign_key_proof(&challenge)?)
    }
    /// A native key only: `UARawDigestRefused` for a UA key.
    pub fn sign_digest_raw(&self, digest: Vec<u8>) -> R<Vec<u8>> {
        Ok(self.raw()?.sign_digest(&a(&digest)?, uw::AllowRawDigest)?)
    }
    /// A native chain's message (1 to 131,072 bytes) on an ed25519 / sr25519 native key (ua-rs-native).
    pub fn sign_message_raw(&self, message: Vec<u8>) -> R<Vec<u8>> {
        Ok(self.raw()?.sign_message(&message, uw::AllowRawDigest)?)
    }
    /// NEAR: ed25519 over `sha256(tx_borsh)`.
    pub fn sign_near_transaction(&self, tx_borsh: Vec<u8>) -> R<Vec<u8>> {
        Ok(self
            .raw()?
            .sign_near_transaction(&tx_borsh, uw::AllowRawDigest)?)
    }
    /// Sui: ed25519 over `blake2b-256(0x000000 ‖ tx_bcs)`.
    pub fn sign_sui_transaction(&self, tx_bcs: Vec<u8>) -> R<Vec<u8>> {
        Ok(self
            .raw()?
            .sign_sui_transaction(&tx_bcs, uw::AllowRawDigest)?)
    }
    /// Stellar: ed25519 over `sha256(network_id ‖ 0x00000002 ‖ tx_xdr)`.
    pub fn sign_stellar_transaction(&self, network_id: Vec<u8>, tx_xdr: Vec<u8>) -> R<Vec<u8>> {
        Ok(self
            .raw()?
            .sign_stellar_transaction(&a(&network_id)?, &tx_xdr, uw::AllowRawDigest)?)
    }
    /// Hedera Ed25519: ed25519 over the body bytes.
    pub fn sign_hedera_transaction(&self, body_bytes: Vec<u8>) -> R<Vec<u8>> {
        Ok(self
            .raw()?
            .sign_hedera_transaction(&body_bytes, uw::AllowRawDigest)?)
    }
    /// A Polkadot key's SS58 address at `prefix`.
    #[frb(sync)]
    pub fn ss58_address(&self, prefix: i64) -> R<String> {
        Ok(self.native()?.ss58_address(int(prefix)?)?)
    }
    /// A Bitcoin key's witness program: the version byte, then the program.
    #[frb(sync)]
    pub fn witness_program(&self) -> R<Vec<u8>> {
        self.native()?
            .witness_program()
            .map(|(v, p)| [&[v][..], &p].concat())
            .ok_or_else(arg)
    }
    fn raw(&self) -> R<&uw::NativeKey> {
        match &*self.0 {
            KeyInner::Ua(_) => Err(UAError {
                code: "UARawDigestRefused".into(),
                reason: String::new(),
            }),
            KeyInner::Native(n) => Ok(n),
        }
    }
}

impl UaKeyList {
    /// Adds `k` at the next position (the list shares the handle).
    #[frb(sync)]
    pub fn push(&mut self, k: &UaKey) {
        self.0.push(Arc::clone(&k.0));
    }
}

impl UaKemKey {
    #[frb(sync)]
    pub fn kem_pk(&self) -> Vec<u8> {
        self.0.kem_pk()
    }
    /// The shared secret.
    pub fn decaps(&self, mlkem_ct: Vec<u8>, x25519_eph: Vec<u8>) -> R<SecretBytes> {
        out(&*self.0.decaps(&mlkem_ct, &a(&x25519_eph)?)?)
    }
    /// The plaintext.
    pub fn open(&self, purpose: String, aad: Vec<u8>, sealed: UaSealed) -> R<SecretBytes> {
        let s = uw::Sealed {
            version: 1,
            scheme: 1,
            mlkem_ct: sealed.mlkem_ct,
            x25519_eph: a(&sealed.x25519_eph)?,
            ciphertext: sealed.ciphertext,
        };
        out(&self.0.open(&purpose, &aad, &s)?)
    }
    /// A container's plaintext, accepted as `expect_json` says (spec §6.3); `members_json` / `accepted_json` / `current_json`
    /// null = none.
    pub fn open_container(
        &self,
        container_json: String,
        expect_json: String,
        members_json: Option<String>,
        accepted_json: Option<String>,
        current_json: Option<String>,
    ) -> R<SecretBytes> {
        let (c, o) = (
            container(&container_json)?,
            Opening::read(&expect_json, members_json, accepted_json, current_json)?,
        );
        out(&o.with(|e, m, x, acc| self.0.open_container(&c, e, m, x, acc))?)
    }
}

impl UaLinkSession {
    fn with<T>(&self, f: impl FnOnce(&uw::LinkSession) -> T) -> R<T> {
        self.0
            .lock()
            .map_err(|_| arg())?
            .as_ref()
            .map(f)
            .ok_or_else(|| UAError {
                code: "UAKeyRevoked".into(),
                reason: String::new(),
            })
    }
    #[frb(sync)]
    pub fn kem_pk(&self) -> R<Vec<u8>> {
        self.with(uw::LinkSession::kem_pk)
    }
    #[frb(sync)]
    pub fn short_code(&self) -> R<String> {
        self.with(uw::LinkSession::short_code)
    }
}

impl UaZetherKey {
    /// `Y`, 128 bytes.
    #[frb(sync)]
    pub fn y(&self) -> Vec<u8> {
        self.0.y()
    }
    #[frb(sync)]
    pub fn ua_id(&self) -> Vec<u8> {
        self.0.ua().to_vec()
    }
    /// zether-prover's commands with this handle's key; no request field carries a key.
    pub fn call(&self, cmd: String, request_json: String) -> R<String> {
        Ok(self.0.call(&cmd, request_json.as_bytes())?)
    }
    pub fn seal_balance_cache(&self, entries_json: &SecretBytes) -> R<String> {
        Ok(self.0.seal_balance_cache(entries_json.get())?)
    }
    /// The cache's plaintext.
    pub fn open_balance_cache(&self, box_json: String) -> R<SecretBytes> {
        out(&self.0.open_balance_cache(box_json.as_bytes())?)
    }
}

impl UaPqzKey {
    #[frb(sync)]
    pub fn pk(&self) -> Vec<u8> {
        self.0.pk()
    }
    /// The PQZ commands with this handle's key; the whole JSON (at most 1,052,672 bytes), never sized by a query.
    pub fn call(&self, cmd: String, request_json: String) -> R<String> {
        Ok(self.0.call(&cmd, request_json.as_bytes())?)
    }
    pub fn seal_balance_cache(&self, entries: &SecretBytes) -> R<String> {
        Ok(self.0.seal_balance_cache(entries.get())?)
    }
    /// The cache's plaintext.
    pub fn open_balance_cache(&self, box_json: String) -> R<SecretBytes> {
        out(&self.0.open_balance_cache(box_json.as_bytes())?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A fault of the library has one name in every binding (ua-c's status 10); another error keeps its own.
    #[test]
    fn a_library_fault_has_one_name() {
        assert_eq!(UAError::from(uw::Error::InternalFault).code, "UAInternal");
        assert_eq!(UAError::from(uw::Error::Argument).code, "UAArgument");
    }

    /// The in-place path over ua-rs's `SecretBytes` (its blocks, zeroing and locking: ua-rs's `secret_bytes_zeroed_on_dispose`).
    #[test]
    fn secret_in_place_write_and_read() {
        let mut s = secret_alloc(100).unwrap();
        let p = s.addr();
        assert_eq!((p % 16384, s.size()), (0, 100));
        // Dart's in-place write
        // SAFETY: `p` is the first of `s`'s 100 bytes, `s` alive and not borrowed
        unsafe { std::ptr::write_bytes(p as *mut u8, 0xa5, 100) };
        assert_eq!(s.get(), &[0xa5; 100][..]);
        assert_eq!(s.addr(), p, "never moved");
    }

    #[test]
    fn secret_sizes_and_outputs() {
        let e = secret_alloc(0).unwrap();
        assert_eq!((e.size(), e.get().len()), (0, 0), "an empty secret");
        assert_eq!(
            secret_alloc(i64::try_from(uw::SECRET_MAX + 1).unwrap())
                .err()
                .map(|e| e.code),
            Some("UAArgument".into())
        );
        assert_eq!(
            secret_alloc(-1).err().map(|e| e.code),
            Some("UAArgument".into()),
            "a negative length (T13 C4)"
        );
        assert_eq!(out(b"words").unwrap().get(), b"words");
    }

    /// Every secret parameter of this file is a `SecretBytes`, every secret output too (the surface frb generates from).
    #[test]
    fn secrets_never_cross_the_codec() {
        let all = include_str!("wallet.rs");
        // the file less this test module (the pool's calls follow it)
        let pool = all.rfind("// --- the Zether pool (zether-pool L3").unwrap();
        let src = &[
            &all[..all.find("#[cfg(test)]\nmod tests").unwrap()],
            &all[pool..],
        ]
        .concat();
        for p in [
            "words",
            "bip39_passphrase",
            "vault_passphrase",
            "prf32",
            "secret_key",
            "answers",
            "old_passphrase",
            "new_passphrase",
            "pt",
            "key32",
            "ikm",
            "key_bytes",
            "entries_json",
            "entries",
            "view_key",
        ] {
            let decl = format!("{p}: ");
            let at: Vec<usize> = src
                .match_indices(&decl)
                .map(|(i, _)| i)
                .filter(|i| !src[..*i].ends_with(|c: char| c.is_alphanumeric() || c == '_'))
                .collect();
            assert!(!at.is_empty(), "{p} not found");
            for i in at {
                let ty = &src[i + decl.len()..];
                assert!(
                    [
                        "&SecretBytes",
                        "Option<Secret>",
                        "Vec<SecretBytes>",
                        "Option<&'a SecretBytes>"
                    ]
                    .iter()
                    .any(|t| ty.starts_with(t)),
                    "{p} crosses the codec"
                );
            }
        }
        for f in [
            "fn decaps(",
            "fn open(",
            "fn open_container(",
            "fn aead_open(",
            "fn hkdf_sha256(",
            "fn export_pqz_leaf_raw(",
            "fn export_pqz_leaf_raw_version(",
            "fn reveal(",
            "fn take(",
            "fn open_balance_cache(",
            "fn view_key_export(",
        ] {
            for at in src.match_indices(f).map(|(i, _)| i) {
                let sig = &src[at..at + src[at..].find('{').unwrap()];
                assert!(
                    sig.contains("SecretBytes>"),
                    "{f} returns bytes through the codec"
                );
            }
        }
        assert!(src.contains("pub ss: SecretBytes,"));
    }
}

// --- the Zether pool (zether-pool L3 Task 25, ZAP-0076, ZAP-0079) -----------------------------------------------------------

/// The pool's spend handle of a UA on one (chainUid, token) (`UaWallet::pool_spend`): `poolSeed` stays in the wallet's store
/// (lock and disposal revoke it: `UAKeyRevoked`).
#[frb(opaque)]
pub struct UaPoolSpend(uw::ZetherPoolSpend, Live);
/// A viewing handle of the pool (`pool_view_import`: the full or the incoming tier of a view key, as exported).
#[frb(opaque)]
pub struct UaPoolView(uw::ZetherPoolViewHandle, Live);
/// A payment KEM key of a UA (`UaWallet::payment_kem_key`): its secret stays in the wallet's store.
#[frb(opaque)]
pub struct UaPaymentKemKey(Arc<uw::PaymentKemKey>, Live);
/// The handles a pool command may use: the signers by position (a command's `by` names them), a UA key, a Zether key and a
/// payment KEM key, each optional; the bundle shares the handles. A UA key slot given a native key answers `UAArgument`.
#[frb(opaque)]
pub struct UaPoolHandles {
    signers: Vec<Arc<KeyInner>>,
    ua: Option<Arc<KeyInner>>,
    zether: Option<Arc<fzether::ZetherKey>>,
    payment_kem: Option<Arc<uw::PaymentKemKey>>,
}

pub fn pool_handles_new() -> UaPoolHandles {
    UaPoolHandles {
        signers: Vec::new(),
        ua: None,
        zether: None,
        payment_kem: None,
    }
}
impl UaPoolHandles {
    /// Adds `k` as the next signer.
    #[frb(sync)]
    pub fn push_signer(&mut self, k: &UaKey) {
        self.signers.push(Arc::clone(&k.0));
    }
    #[frb(sync)]
    pub fn set_ua(&mut self, k: &UaKey) {
        self.ua = Some(Arc::clone(&k.0));
    }
    #[frb(sync)]
    pub fn set_zether(&mut self, k: &UaZetherKey) {
        self.zether = Some(Arc::clone(&k.0));
    }
    #[frb(sync)]
    pub fn set_payment_kem(&mut self, k: &UaPaymentKemKey) {
        self.payment_kem = Some(Arc::clone(&k.0));
    }
    fn with<T>(&self, f: impl FnOnce(&pool::PoolHandles<'_>) -> R<T>) -> R<T> {
        let signers: Vec<&dyn uw::Signer> = self.signers.iter().map(|k| signer(k)).collect();
        let ua = match self.ua.as_deref() {
            None => None,
            Some(KeyInner::Ua(u)) => Some(u),
            Some(KeyInner::Native(_)) => return Err(arg()),
        };
        f(&pool::PoolHandles {
            signers: &signers,
            ua,
            zether: self.zether.as_deref(),
            payment_kem: self.payment_kem.as_deref(),
        })
    }
}

/// Loads the pool's proving and verifying keys from the release transcript, once per process (`UAPoolTranscript` unless it is
/// the release file byte for byte); a second load changes nothing. The transcript is a byte input, never a command field.
pub fn pool_keys_load(transcript: Vec<u8>) -> R<()> {
    Ok(pool::pool_keys_load(&transcript)?)
}
/// The pool's commands: JSON `[{name, doors, fields}]`, ua-rs's `POOL_COMMANDS` (doors: 1 free, 2 spend, 4 and 8 view).
pub fn pool_commands() -> String {
    pool::pool_commands_json()
}
/// A free pool command (door 1): JSON in, JSON out.
pub fn pool_call(cmd: String, request_json: String, h: &UaPoolHandles) -> R<String> {
    h.with(|h| Ok(pool::pool_call(&cmd, request_json.as_bytes(), h)?))
}
/// A registration's `args` -> `{calldata}` (the registry entry's calldata byte for byte).
pub fn registry_calldata(args_json: String) -> R<String> {
    Ok(scaas_ua::json::registry_call_json(&args_json)?)
}
/// A viewing handle from an exported view key (`view_key`, a `SecretBytes`: never through frb's codec or the JSON, review
/// cx-F-7) and `request_json` `{named, kemRecords}`, and the import's JSON answer.
pub fn pool_view_import(view_key: &SecretBytes, request_json: String) -> R<(UaPoolView, String)> {
    let (v, json) = pool::pool_view_import(view_key.get(), request_json.as_bytes())?;
    Ok((UaPoolView(v, Live::new()), json))
}
fn word<const N: usize>(b: &[u8]) -> R<[u8; N]> {
    b.try_into().map_err(|_| arg())
}
impl UaWallet {
    /// The pool's spend handle of `ua` (32 bytes) on `chain_uid` (32) and `token` (20).
    pub fn pool_spend(&self, ua: Vec<u8>, chain_uid: Vec<u8>, token: Vec<u8>) -> R<UaPoolSpend> {
        Ok(UaPoolSpend(
            self.0
                .zether_pool_spend(word(&ua)?, word(&chain_uid)?, word(&token)?)?,
            Live::new(),
        ))
    }
    /// The payment KEM key of `ua` (32 bytes) for a family at a version.
    pub fn payment_kem_key(&self, ua: Vec<u8>, family: u8, version: u64) -> R<UaPaymentKemKey> {
        Ok(UaPaymentKemKey(
            Arc::new(self.0.payment_kem_key(word(&ua)?, family, version)?),
            Live::new(),
        ))
    }
}
impl UaPoolSpend {
    /// A spend-door command (door 2) with this handle's seed.
    pub fn call(&self, cmd: String, request_json: String, h: &UaPoolHandles) -> R<String> {
        h.with(|h| Ok(self.0.pool_call(&cmd, request_json.as_bytes(), h)?))
    }
    /// `poolViewKeyExport`'s bytes (its fields, `confirmed` the check `call` showed): a `SecretBytes`, never in JSON.
    pub fn view_key_export(&self, request_json: String) -> R<SecretBytes> {
        out(&self.0.pool_view_key_export(request_json.as_bytes())?)
    }
}
impl UaPoolView {
    /// A viewing-door command (doors 4 and 8) with this handle's key.
    pub fn call(&self, cmd: String, request_json: String, h: &UaPoolHandles) -> R<String> {
        h.with(|h| Ok(self.0.pool_call(&cmd, request_json.as_bytes(), h)?))
    }
    /// A view key below this handle's tier, as `UaPoolSpend::view_key_export`.
    pub fn view_key_export(&self, request_json: String) -> R<SecretBytes> {
        out(&self.0.pool_view_key_export(request_json.as_bytes())?)
    }
}
impl UaPaymentKemKey {
    #[frb(sync)]
    pub fn kem_pk(&self) -> Vec<u8> {
        self.0.kem_pk()
    }
    #[frb(sync)]
    pub fn kem_pk_hash(&self) -> Vec<u8> {
        self.0.kem_pk_hash().to_vec()
    }
}

// --- the PQZ pool (pqz-pool L3 Task 23, PQP-0115), apart from the Zether pool: ua-rs's PQZ pool command doors ---------------

/// The PQZ pool's spend handle of a UA, one for every chain and token (`UaWallet::pqz_pool_spend`): its seed stays in the
/// wallet's store (lock and disposal revoke it: `UAKeyRevoked`).
#[frb(opaque)]
pub struct UaPqzPoolSpend(qpool::PqzPoolSpend, Live);
/// A viewing handle of the PQZ pool (`UaWallet::pqz_pool_view_import`): no proving and no signing call.
#[frb(opaque)]
pub struct UaPqzPoolView(qpool::PqzPoolViewHandle, Live);
/// The PQZ key of an OFFCHAIN scope ([`wallet_pqz_scoped_key`]): the auditor's key `poolLinkRead` takes.
#[frb(opaque)]
pub struct UaPqzScopedKey(Arc<scaas_ua::pqz3k::PqzKeyHandle>, Live);
impl UaPqzScopedKey {
    #[frb(sync)]
    pub fn pk(&self) -> Vec<u8> {
        self.0.pk()
    }
}
/// The handles a PQZ pool command may use, as [`UaPoolHandles`]: the signers by position, a UA key, a PQZ key, an auditor's
/// scoped key and a payment KEM key, each optional; the bundle shares the handles.
#[frb(opaque)]
pub struct UaPqzPoolHandles {
    signers: Vec<Arc<KeyInner>>,
    ua: Option<Arc<KeyInner>>,
    pqz: Option<Arc<fpqz::PqzKey>>,
    auditor: Option<Arc<scaas_ua::pqz3k::PqzKeyHandle>>,
    payment_kem: Option<Arc<uw::PaymentKemKey>>,
}

pub fn pqz_pool_handles_new() -> UaPqzPoolHandles {
    UaPqzPoolHandles {
        signers: Vec::new(),
        ua: None,
        pqz: None,
        auditor: None,
        payment_kem: None,
    }
}
impl UaPqzPoolHandles {
    /// Adds `k` as the next signer.
    #[frb(sync)]
    pub fn push_signer(&mut self, k: &UaKey) {
        self.signers.push(Arc::clone(&k.0));
    }
    #[frb(sync)]
    pub fn set_ua(&mut self, k: &UaKey) {
        self.ua = Some(Arc::clone(&k.0));
    }
    #[frb(sync)]
    pub fn set_pqz(&mut self, k: &UaPqzKey) {
        self.pqz = Some(Arc::clone(&k.0));
    }
    #[frb(sync)]
    pub fn set_auditor(&mut self, k: &UaPqzScopedKey) {
        self.auditor = Some(Arc::clone(&k.0));
    }
    #[frb(sync)]
    pub fn set_payment_kem(&mut self, k: &UaPaymentKemKey) {
        self.payment_kem = Some(Arc::clone(&k.0));
    }
    fn with<T>(&self, f: impl FnOnce(&qpool::PqzPoolHandles<'_>) -> R<T>) -> R<T> {
        let signers: Vec<&dyn uw::Signer> = self.signers.iter().map(|k| signer(k)).collect();
        let ua = match self.ua.as_deref() {
            None => None,
            Some(KeyInner::Ua(u)) => Some(u),
            Some(KeyInner::Native(_)) => return Err(arg()),
        };
        f(&qpool::PqzPoolHandles {
            signers: &signers,
            ua,
            pqz: self.pqz.as_deref().map(Into::into),
            auditor: self.auditor.as_deref(),
            payment_kem: self.payment_kem.as_deref(),
            verified: None,
        })
    }
}

/// The PQZ pool's commands: JSON `[{name, doors, keys, fields}]`, ua-rs's `PQZ_POOL_COMMANDS`.
pub fn pqz_pool_commands() -> String {
    qpool::pqz_pool_commands_json()
}
/// A free PQZ pool command (door 1): JSON in, JSON out.
pub fn pqz_pool_call(cmd: String, request_json: String, h: &UaPqzPoolHandles) -> R<String> {
    h.with(|h| Ok(qpool::pqz_pool_call(&cmd, request_json.as_bytes(), h)?))
}
/// The PQZ key of an OFFCHAIN scope: `ua` (32 bytes) of `kind` (an `msig`'s is refused) on `chain_uid` (32), `token` 20 bytes or empty for the scope the chain's
/// tokens share. A free function, as [`wallet_pqz_key_version`]: the Dart facade refuses a version outside u64.
pub fn wallet_pqz_scoped_key(
    w: &UaWallet,
    account: i64,
    index: i64,
    ua: Vec<u8>,
    kind: i64,
    chain_uid: Vec<u8>,
    token: Vec<u8>,
    version: u64,
) -> R<UaPqzScopedKey> {
    let scope = scaas_ua::pqz3k::Scope {
        account: int(account)?,
        index: int(index)?,
        ua: word(&ua)?,
        kind: int(kind)?,
        chain_uid: word(&chain_uid)?,
        token: if token.is_empty() {
            None
        } else {
            Some(word(&token)?)
        },
        version,
    };
    Ok(UaPqzScopedKey(
        Arc::new(w.0.pqz_scoped_key(&scope)?),
        Live::new(),
    ))
}
impl UaWallet {
    /// The PQZ pool's spend handle of `ua` (32 bytes).
    pub fn pqz_pool_spend(&self, ua: Vec<u8>) -> R<UaPqzPoolSpend> {
        Ok(UaPqzPoolSpend(
            self.0.pqz_pool_spend(word(&ua)?)?,
            Live::new(),
        ))
    }
    /// A viewing handle from an exported view key (`view_key`, a `SecretBytes`: never through frb's codec or the JSON) and
    /// `request_json` `{ua, chainUid, records, readsAgreed}`, and the import's JSON answer.
    pub fn pqz_pool_view_import(
        &self,
        view_key: &SecretBytes,
        request_json: String,
    ) -> R<(UaPqzPoolView, String)> {
        let (v, json) =
            qpool::pqz_pool_view_import(&self.0, view_key.get(), request_json.as_bytes())?;
        Ok((UaPqzPoolView(v, Live::new()), json))
    }
}
impl UaPqzPoolSpend {
    /// A spend-door command (door 2) with this handle's seed.
    pub fn call(&self, cmd: String, request_json: String, h: &UaPqzPoolHandles) -> R<String> {
        h.with(|h| Ok(self.0.pool_call(&cmd, request_json.as_bytes(), h)?))
    }
    /// `poolViewKeyExport`'s bytes (its fields, `confirmed` the terms `call` showed): a `SecretBytes`, never in JSON.
    pub fn view_key_export(&self, request_json: String) -> R<SecretBytes> {
        out(&self.0.pool_view_key_export(request_json.as_bytes())?)
    }
}
impl UaPqzPoolView {
    /// A viewing-door command (doors 4 and 8) with this handle's key.
    pub fn call(&self, cmd: String, request_json: String, h: &UaPqzPoolHandles) -> R<String> {
        h.with(|h| Ok(self.0.pool_call(&cmd, request_json.as_bytes(), h)?))
    }
    /// A view key below this handle's tier, as `UaPqzPoolSpend::view_key_export`.
    pub fn view_key_export(&self, request_json: String) -> R<SecretBytes> {
        out(&self.0.pool_view_key_export(request_json.as_bytes())?)
    }
}
