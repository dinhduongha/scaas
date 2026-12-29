// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The manifest, discovery, import and the sealed backup (spec §6.3, §8.3, §8.4, C-03, C-11; clientkeys `seal.js`; T9).
//!
//! The [`Manifest`] is the wallet's public record: the UA keys, native keys and KEM keys written at their first use, the
//! imported keys, `backup_generation` and `backup_senders`; `lock()` keeps it, it travels in the backup and link payloads (its
//! `entries`) and in a vault of label `manifest`. It is never a trust anchor. An imported key ([`Wallet::import_native_key`])
//! is tagged with its network (CLI-SGN-0011: refused for any other) and stored as `native-import:<network>:<n>`; as a UA it takes the
//! derived kind of its own scheme only ([`Wallet::imported_ua_key`], T20c, owner 2026-11-08: `0x0108` / `0x0102`), listed in
//! `importedUas` (never in `entries`) and carried by the backup payload's `manifest.importedUas`. A PQZ key this
//! wallet rebuilt from an `msig`'s k-of-n backup (T16a; `Wallet::reconstruct_pqz_seed`, feature `pqz`) persists the same way
//! (T16b, owner 2026-11-06): listed in the manifest's `pqzHeld`, its `seed32` in a vault of label
//! `pqz-held:<ua>:<version>:<pqzKeyHash>` (keyed `(ua, version, pqzKeyHash)`, spec 3g §7.2 C8 / F-14) and in the backup's
//! `secrets` under that label; reopening either checks the key against `pqzKeyHash` before it is held.
//!
//! The key lock (user-profiles spec §7.4, CLI-UPR-0024): an import sealed under its own passphrase is the label vault
//! `native-import-locked:<network>:<n>` (a pin envelope only, [`super::Vault`]), still listed under `imports` and marked in the
//! manifest's `keyLocked`; it opens by [`Wallet::open_label_vault`] with that passphrase only, the same-DEK re-seal and the
//! retained-PRF open refuse it, and the backup and link payloads leave it out ([`Wallet::backup_left_out`] counts them).
//!
//! A backup ([`Wallet::backup_seal`]) is the container `scaas/backup/v1` of `BackupPayload {v: 1, generation, entropy, secrets:
//! [{label, bytes}], manifest: {entries: [{kind, account, index, ua}]}}`, JSON in this field order (owner 2026-11-05), each
//! seal raising `backup_generation`; the BIP-39 passphrase is never in it. [`Wallet::restore_backup`] opens it only as
//! [`super::KemKeyPair::open_container`] accepts it, then the payload's entropy must derive `sender.ua` at the manifest entry
//! naming it (`ContainerSender`), and over a device that holds this wallet an older generation is `BackupRollback` unless the
//! caller passes [`AllowRollback`]; an equal generation installs nothing. UNAUDITED.
use super::eip712::{from_hex, to_hex};
use super::kem::{kem_encaps, Encapsulated};
use super::seal::{
    is_sender_kind, now, seal_container, seal_container_with, ContainerExpect, ContainerSigner,
    Recipient, SealedContainer, PURPOSE_BACKUP, PURPOSE_LINK,
};
use super::store::Arena;
use super::vault::{key_locked, PrfEnvelope, Unlock, Vault, KEY_LOCKED, SEED_LENGTHS};
use super::{
    bounded, derive, seed_of, Error, KemKeyPair, KeyId, NativeKey, Network, Result, UaKey, Wallet,
};
use crate::derive_ua;
use crate::ua_portable::{Accepted, Current, Members};
use base64ct::{Base64UrlUnpadded, Encoding};
use serde_json::Value;
use zeroize::Zeroizing;

/// A UA key the wallet used: `{kind, account, index, ua}` (index 0 for the EIP-2333 kinds).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ManifestEntry {
    pub kind: u16,
    pub account: u32,
    pub index: u32,
    pub ua: [u8; 32],
}

/// A native key the wallet used.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NativeEntry {
    pub network: Network,
    pub coin_type: Option<u32>,
    pub index: u32,
    /// Bitcoin's chain: 0 receive, 1 change (written as `"change": 1` only when 1, so earlier manifests keep their bytes).
    pub change: u32,
}

/// A KEM key the wallet used (derived from its UA key: spec §6.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KemEntry {
    pub ua: [u8; 32],
    pub version: u64,
}

/// An imported key: `native-import:<network>:<n>`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ImportEntry {
    pub network: Network,
    pub n: u32,
}

/// The UA of an imported key (T20c, owner 2026-11-08): `{kind, source, ua}`, `source` the import's label
/// `native-import:<network>:<n>`, `kind` its network's scheme kind (`0x0108` / `0x0102`), `ua` the id its secret gives.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ImportedUaEntry {
    pub kind: u16,
    pub source: ImportEntry,
    pub ua: [u8; 32],
}

/// A PQZ key held for `msig` `ua`'s key record `version`: rebuilt from its k-of-n backup (T16a / T16b), label
/// `pqz-held:<ua>:<version>:<pqzKeyHash>`; or drawn for a record with the opening (MOK-0001), which the label then names too:
/// `…:<chainUid>:<token>`, `shared` in the token's place for `offchain-shared`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PqzHeldEntry {
    pub ua: [u8; 32],
    pub version: u64,
    pub pqz_key_hash: [u8; 32],
    /// The opening record the seed is for; `None`: a registry-class key. The seed never serves both (MOK-0003).
    pub opening: Option<PqzHeldOpening>,
}

/// A registry: its chain and its address. A group's members differ by registry (CTR-UA-0044).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RegistryId {
    pub chain_uid: [u8; 32],
    pub registry: [u8; 20],
}

/// One k-of-n backup of one PQZ key, by name (MOK-0005): the key, who signed its containers and their `created` time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PqzBackupName {
    pub pqz_key_hash: [u8; 32],
    pub signer: [u8; 32],
    pub created: u64,
}

/// What the operator's wallet keeps of a backup it made of a held key (MOK-0005 item 2): public data, no container.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PqzBackupRecord {
    pub name: PqzBackupName,
    pub msig_ua: [u8; 32],
    pub version: u64,
    pub k: u8,
    /// Whom share `i + 1` was sealed to, at most 16.
    pub recipients: Vec<[u8; 32]>,
    /// Bit `i`: `recipients[i]` answered that it holds none (`PQZ_SHARES_FULL`).
    pub refused: u16,
}

/// A share this wallet accepted (MOK-0005 item 3), sealed as it came, with the registry it came with.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeptPqzShare {
    pub registry: RegistryId,
    /// The backup it is of: a resealed container's own signer and time are its reseller's.
    pub backup: PqzBackupName,
    pub msig_ua: [u8; 32],
    pub container: SealedContainer,
}

/// The scope of an opening record (CTR-PQZ-0037): the chain and the token (`None`: `offchain-shared`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PqzHeldOpening {
    pub chain_uid: [u8; 32],
    pub token: Option<[u8; 20]>,
}

impl PqzHeldEntry {
    /// Its secret's place in the arena. An opening record's seed has another one than a registry key's, so neither the facade
    /// ([`Wallet::pqz_held_key`]) nor the proof path finds it (MOK-0003).
    #[cfg(feature = "pqz")]
    pub(crate) fn key_id(&self) -> KeyId {
        match self.opening {
            None => KeyId::PqzHeld(self.pqz_key_hash),
            Some(_) => KeyId::PqzHeldOpening(self.pqz_key_hash),
        }
    }
}

/// The wallet's public record (spec §8.3).
// ponytail: no `label` / `created` per entry, no KEM `origin` and no FROST shares: nothing produces them in this round; add
// them with their first producer (a random KEM key, a DKG share, a naming call).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Manifest {
    pub entries: Vec<ManifestEntry>,
    pub natives: Vec<NativeEntry>,
    /// The Polkadot junction paths the wallet used (ua-rs-native spec §4.4): public, at most 64, written only when not empty.
    pub polkadot_paths: Vec<String>,
    pub kem: Vec<KemEntry>,
    pub imports: Vec<ImportEntry>,
    /// The imports sealed key-locked (`native-import-locked:<network>:<n>`, user-profiles spec §7.4): each also under
    /// `imports`; written after `imports` only when not empty, so earlier manifests keep their bytes.
    pub key_locked: Vec<ImportEntry>,
    /// The UAs of imported keys (T20c): one entry per `source`, never in `entries`.
    pub imported_uas: Vec<ImportedUaEntry>,
    /// The PQZ keys rebuilt from an `msig`'s k-of-n backup (T16b): public, the `seed32` is in the arena only.
    pub pqz_held: Vec<PqzHeldEntry>,
    /// The key hashes of the opening keys this wallet drew itself (MOK-0012), written, after `pqzHeld`, only when not empty; in no backup and
    /// no link: a wallet made from one does not know what backups the first one makes.
    pub pqz_drawn: Vec<[u8; 32]>,
    /// The backups this wallet made of its held opening keys (MOK-0005), oldest first: written, after `pqzHeld`, only when not
    /// empty, as `pqzShares`.
    pub pqz_backups: Vec<PqzBackupRecord>,
    /// The shares of a group's PQZ key this wallet keeps (MOK-0005).
    pub pqz_shares: Vec<KeptPqzShare>,
    /// The generation of the last backup this wallet sealed or restored (§6.3).
    pub backup_generation: u64,
    /// The UAs whose backups this wallet agreed to hold: a restore's approved sender set (§6.3).
    pub backup_senders: Vec<[u8; 32]>,
    /// The next BIP-85 child index (scaas-sdk spec §6.4): a high-water mark, raised by [`Wallet::bip85_child`], never lowered;
    /// written last and only when not zero, so every earlier manifest keeps its bytes.
    pub bip85_next: u32,
}

/// A manifest vault's JSON (spec §9.3): 1 MiB, `{entries: [{…}]}` is depth 3.
const MANIFEST_JSON: usize = 1 << 20;
const MANIFEST_DEPTH: usize = 3;
/// A backup payload: `{manifest: {entries: [{…}]}}` is depth 4.
const PAYLOAD_DEPTH: usize = 4;
/// `gap` of [`Wallet::discover_candidates`].
const GAP_MAX: u32 = 1024;
/// At most this many `polkadotPaths` (spec §4.4: the manifest is outside input on restore).
pub(crate) const MAX_POLKADOT_PATHS: usize = 64;
/// The prefix of an imported key's label.
const IMPORT: &str = "native-import:";
/// The prefix of a rebuilt PQZ key's label (T16b).
const PQZ_HELD: &str = "pqz-held:";
/// The token's place in the label of a key held for an `offchain-shared` record.
const SHARED: &str = "shared";

impl Manifest {
    pub(crate) fn add_ua(&mut self, kind: u16, account: u32, index: u32, ua: [u8; 32]) {
        let e = ManifestEntry {
            kind,
            account,
            index,
            ua,
        };
        if !self.entries.contains(&e) {
            self.entries.push(e);
        }
    }
    pub(crate) fn add_native(
        &mut self,
        network: Network,
        coin_type: Option<u32>,
        index: u32,
        change: u32,
    ) {
        let e = NativeEntry {
            network,
            coin_type,
            index,
            change,
        };
        if !self.natives.contains(&e) {
            self.natives.push(e);
        }
    }
    pub(crate) fn add_polkadot_path(&mut self, path: &str) {
        if !self.polkadot_paths.iter().any(|p| p == path)
            && self.polkadot_paths.len() < MAX_POLKADOT_PATHS
        {
            self.polkadot_paths.push(path.to_owned());
        }
    }
    pub(crate) fn add_kem(&mut self, ua: [u8; 32], version: u64) {
        let e = KemEntry { ua, version };
        if !self.kem.contains(&e) {
            self.kem.push(e);
        }
    }
    /// `e` as the entry of its `source`: a listed entry of that source is replaced (the id is the secret's, never the manifest's).
    fn set_imported_ua(&mut self, e: ImportedUaEntry) {
        match self.imported_uas.iter_mut().find(|x| x.source == e.source) {
            Some(x) => *x = e,
            None => self.imported_uas.push(e),
        }
    }
    /// Marks import `e` key-locked.
    fn lock_import(&mut self, e: ImportEntry) {
        if !self.key_locked.contains(&e) {
            self.key_locked.push(e);
        }
    }
    #[cfg(feature = "pqz")]
    pub(crate) fn add_pqz_held(&mut self, e: PqzHeldEntry) {
        if !self.pqz_held.contains(&e) {
            self.pqz_held.push(e);
        }
    }
    /// `Argument` if the manifest lists key `hash` for another use than `opening`: one seed has one use (MOK-0003).
    #[cfg(feature = "pqz")]
    pub(crate) fn one_use(&self, hash: &[u8; 32], opening: Option<PqzHeldOpening>) -> Result<()> {
        let other = |e: &PqzHeldEntry| e.pqz_key_hash == *hash && e.opening != opening;
        if self.pqz_held.iter().any(other) {
            return Err(Error::Argument);
        }
        Ok(())
    }

    /// `{v: 1, entries, natives, kem, imports, importedUas, pqzHeld, backupGeneration, backupSenders}` (UAs and hashes `0x` hex),
    /// every list written, empty or not.
    pub fn to_json(&self) -> String {
        let list = |v: Vec<String>| v.join(",");
        let entries = list(self.entries.iter().map(entry_json).collect());
        let natives = list(
            self.natives
                .iter()
                .map(|n| {
                    let c = n.coin_type.map_or("null".to_owned(), |c| c.to_string());
                    let change = if n.change == 1 { ",\"change\":1" } else { "" };
                    format!(
                        "{{\"network\":\"{}\",\"coinType\":{c},\"index\":{}{change}}}",
                        n.network.name(),
                        n.index
                    )
                })
                .collect(),
        );
        // after natives, only when not empty (earlier manifests keep their bytes)
        let paths = if self.polkadot_paths.is_empty() {
            String::new()
        } else {
            let p: Vec<String> = self
                .polkadot_paths
                .iter()
                .map(|p| serde_json::Value::from(p.as_str()).to_string())
                .collect();
            format!(",\"polkadotPaths\":[{}]", p.join(","))
        };
        let kem = list(
            self.kem
                .iter()
                .map(|k| format!("{{\"ua\":\"{}\",\"version\":{}}}", to_hex(&k.ua), k.version))
                .collect(),
        );
        let import =
            |i: &ImportEntry| format!("{{\"network\":\"{}\",\"n\":{}}}", i.network.name(), i.n);
        let imports = list(self.imports.iter().map(import).collect());
        // after imports, only when not empty (earlier manifests keep their bytes)
        let locked = if self.key_locked.is_empty() {
            String::new()
        } else {
            format!(
                ",\"keyLocked\":[{}]",
                list(self.key_locked.iter().map(import).collect())
            )
        };
        let imported_uas = list(self.imported_uas.iter().map(imported_ua_json).collect());
        let held = list(
            self.pqz_held
                .iter()
                .map(|p| {
                    // the opening record's scope only when there is one (earlier manifests keep their bytes)
                    let opening = p.opening.map_or(String::new(), |o| {
                        let token = o
                            .token
                            .map_or("null".to_owned(), |t| format!("\"{}\"", to_hex(&t)));
                        format!(
                            ",\"chainUid\":\"{}\",\"token\":{token}",
                            to_hex(&o.chain_uid)
                        )
                    });
                    format!(
                        "{{\"ua\":\"{}\",\"version\":{},\"pqzKeyHash\":\"{}\"{opening}}}",
                        to_hex(&p.ua),
                        p.version,
                        to_hex(&p.pqz_key_hash)
                    )
                })
                .collect(),
        );
        let senders = list(
            self.backup_senders
                .iter()
                .map(|u| format!("\"{}\"", to_hex(u)))
                .collect(),
        );
        let bip85 = if self.bip85_next == 0 {
            String::new()
        } else {
            format!(",\"bip85Next\":{}", self.bip85_next)
        };
        let drawn = if self.pqz_drawn.is_empty() {
            String::new()
        } else {
            let hash = |h: &[u8; 32]| format!("\"{}\"", to_hex(h));
            format!(
                ",\"pqzDrawn\":[{}]",
                list(self.pqz_drawn.iter().map(hash).collect())
            )
        };
        format!(
            "{{\"v\":1,\"entries\":[{entries}],\"natives\":[{natives}]{paths},\"kem\":[{kem}],\"imports\":[{imports}]{locked},\"importedUas\":[{imported_uas}],\"pqzHeld\":[{held}]{drawn}{},\"backupGeneration\":{},\
             \"backupSenders\":[{senders}]{bip85}}}",
            backups_json(&self.pqz_backups, &self.pqz_shares),
            self.backup_generation
        )
    }

    /// The named fields of a manifest JSON: `Argument` past 1 MiB or depth 3 or for a malformed field; an absent `pqzHeld` or
    /// `importedUas` is none (a manifest written before T16b / T20c).
    pub fn from_json(json: &[u8]) -> Result<Manifest> {
        let v = bounded::json(json, MANIFEST_JSON, MANIFEST_DEPTH)?;
        parse_manifest(&v).ok_or(Error::Argument)
    }
}

/// `,"pqzBackups":[…],"pqzShares":[…]`, each only when not empty.
fn backups_json(backups: &[PqzBackupRecord], shares: &[KeptPqzShare]) -> String {
    let mut s = String::new();
    if !backups.is_empty() {
        let l: Vec<_> = backups.iter().map(PqzBackupRecord::to_json).collect();
        s.push_str(&format!(",\"pqzBackups\":[{}]", l.join(",")));
    }
    if !shares.is_empty() {
        let l: Vec<_> = shares.iter().map(KeptPqzShare::to_json).collect();
        s.push_str(&format!(",\"pqzShares\":[{}]", l.join(",")));
    }
    s
}

/// The two lists of [`backups_json`]; absent is empty, an empty one present is malformed.
fn backups_of(v: &Value) -> Option<(Vec<PqzBackupRecord>, Vec<KeptPqzShare>)> {
    fn all<T>(v: &Value, k: &str, f: impl Fn(&Value) -> Option<T>) -> Option<Vec<T>> {
        match v.get(k) {
            None => Some(vec![]),
            Some(_) => list(v, k)?
                .iter()
                .map(f)
                .collect::<Option<Vec<T>>>()
                .filter(|l| !l.is_empty()),
        }
    }
    Some((
        all(v, "pqzBackups", PqzBackupRecord::from_value)?,
        all(v, "pqzShares", KeptPqzShare::from_value)?,
    ))
}

impl PqzBackupName {
    fn to_json(self) -> String {
        format!(
            "\"pqzKeyHash\":\"{}\",\"signer\":\"{}\",\"created\":{}",
            to_hex(&self.pqz_key_hash),
            to_hex(&self.signer),
            self.created
        )
    }
    fn from_value(v: &Value) -> Option<Self> {
        Some(Self {
            pqz_key_hash: ua_of(v.get("pqzKeyHash")?)?,
            signer: ua_of(v.get("signer")?)?,
            created: v.get("created")?.as_u64()?,
        })
    }
}

impl PqzBackupRecord {
    /// The recipients as one hex string: the manifest's JSON keeps its depth.
    pub(super) fn to_json(&self) -> String {
        format!(
            "{{{},\"msigUa\":\"{}\",\"version\":{},\"k\":{},\"recipients\":\"{}\",\"refused\":{}}}",
            self.name.to_json(),
            to_hex(&self.msig_ua),
            self.version,
            self.k,
            to_hex(&self.recipients.concat()),
            self.refused
        )
    }
    fn from_value(v: &Value) -> Option<Self> {
        let r = from_hex(v.get("recipients")?.as_str()?)?;
        let (recipients, rest) = r.as_chunks::<32>();
        let k = u8::try_from(v.get("k")?.as_u64()?).ok()?;
        let n = recipients.len();
        if !rest.is_empty() || n > 16 || !(1..=n).contains(&usize::from(k)) {
            return None;
        }
        Some(Self {
            name: PqzBackupName::from_value(v)?,
            msig_ua: ua_of(v.get("msigUa")?)?,
            version: v.get("version")?.as_u64()?,
            k,
            recipients: recipients.to_vec(),
            refused: u16::try_from(v.get("refused")?.as_u64()?).ok()?,
        })
    }
}

impl KeptPqzShare {
    /// The container as a JSON string: the manifest's JSON keeps its depth.
    pub(super) fn to_json(&self) -> String {
        format!(
            "{{\"chainUid\":\"{}\",\"registry\":\"{}\",{},\"msigUa\":\"{}\",\"container\":{}}}",
            to_hex(&self.registry.chain_uid),
            to_hex(&self.registry.registry),
            self.backup.to_json(),
            to_hex(&self.msig_ua),
            Value::from(self.container.to_json())
        )
    }
    fn from_value(v: &Value) -> Option<Self> {
        let registry = from_hex(v.get("registry")?.as_str()?)?;
        Some(Self {
            registry: RegistryId {
                chain_uid: ua_of(v.get("chainUid")?)?,
                registry: registry.try_into().ok()?,
            },
            backup: PqzBackupName::from_value(v)?,
            msig_ua: ua_of(v.get("msigUa")?)?,
            container: SealedContainer::from_json(v.get("container")?.as_str()?.as_bytes()).ok()?,
        })
    }
}

fn entry_json(e: &ManifestEntry) -> String {
    format!(
        "{{\"kind\":{},\"account\":{},\"index\":{},\"ua\":\"{}\"}}",
        e.kind,
        e.account,
        e.index,
        to_hex(&e.ua)
    )
}
fn imported_ua_json(e: &ImportedUaEntry) -> String {
    format!(
        "{{\"kind\":{},\"source\":\"{}\",\"ua\":\"{}\"}}",
        e.kind,
        Held::Import(e.source).label(),
        to_hex(&e.ua)
    )
}
/// `{kind, source, ua}`: `source` a canonical `native-import:` label, `kind` its network's scheme kind, `ua` canonical.
fn imported_ua_of(v: &Value) -> Option<ImportedUaEntry> {
    let Held::Import(source) = Held::parse(v.get("source")?.as_str()?).ok()? else {
        return None;
    };
    let kind = u16::try_from(v.get("kind")?.as_u64()?)
        .ok()
        .filter(|k| Some(*k) == source.network.scheme_kind())?;
    Some(ImportedUaEntry {
        kind,
        source,
        ua: ua_of(v.get("ua")?)?,
    })
}
/// The UA the imported secret `s` gives under `kind` (CTR-UA-0006: `keccak256(TAG(kind) ‖ key_data)`).
fn imported_ua(kind: u16, s: &[u8]) -> Result<[u8; 32]> {
    Ok(derive_ua(kind, &derive::ua_key_data(kind, s)?, false)?)
}

fn list<'a>(v: &'a Value, k: &str) -> Option<&'a [Value]> {
    v.get(k)?.as_array().map(Vec::as_slice)
}
fn u31(v: &Value, k: &str) -> Option<u32> {
    u32::try_from(v.get(k)?.as_u64()?)
        .ok()
        .filter(|x| *x < derive::HARDENED)
}
/// A UA as `0x` and 64 lower-case hex digits (as clientkeys `hex` writes it), nothing else.
fn ua_of(v: &Value) -> Option<[u8; 32]> {
    let s = v.as_str()?;
    let b: [u8; 32] = from_hex(s)?.try_into().ok()?;
    (to_hex(&b) == s).then_some(b)
}
fn network_of(v: &Value) -> Option<Network> {
    Network::from_name(v.get("network")?.as_str()?)
}
fn import_of(v: &Value) -> Option<ImportEntry> {
    Some(ImportEntry {
        network: network_of(v)?,
        n: u32::try_from(v.get("n")?.as_u64()?).ok()?,
    })
}
fn entry_of(v: &Value) -> Option<ManifestEntry> {
    let kind = u16::try_from(v.get("kind")?.as_u64()?).ok()?;
    Some(ManifestEntry {
        kind,
        account: u31(v, "account")?,
        index: u31(v, "index")?,
        ua: ua_of(v.get("ua")?)?,
    })
}

fn parse_manifest(v: &Value) -> Option<Manifest> {
    if v.get("v")?.as_u64()? != 1 {
        return None;
    }
    let (pqz_backups, pqz_shares) = backups_of(v)?;
    let natives = list(v, "natives")?
        .iter()
        .map(|n| {
            let coin_type = match n.get("coinType")? {
                Value::Null => None,
                c => Some(
                    u32::try_from(c.as_u64()?)
                        .ok()
                        .filter(|x| *x < derive::HARDENED)?,
                ),
            };
            // `change` absent (0) or 1, nothing else
            let change = match n.get("change") {
                None => 0,
                Some(c) => c.as_u64().filter(|c| *c == 1).map(|_| 1)?,
            };
            // only an entry `derive_native` can write (T13 C7): `change` 1 on Bitcoin only, a coin type the network takes
            let network = network_of(n)?;
            if (change == 1 && !network.bitcoin()) || network.coin_ok(coin_type).is_err() {
                return None;
            }
            Some(NativeEntry {
                network,
                coin_type,
                index: u31(n, "index")?,
                change,
            })
        })
        .collect::<Option<_>>()?;
    // absent in a manifest written before ua-rs-native: none; else at most 64 distinct paths, each a valid junction path
    let polkadot_paths: Vec<String> = match v.get("polkadotPaths") {
        None => vec![],
        Some(_) => list(v, "polkadotPaths")?
            .iter()
            .map(|p| {
                p.as_str()
                    .filter(|s| super::substrate::parse_path(s).is_ok_and(|j| !j.is_empty()))
                    .map(str::to_owned)
            })
            .collect::<Option<_>>()?,
    };
    if polkadot_paths.len() > MAX_POLKADOT_PATHS
        || polkadot_paths
            .iter()
            .enumerate()
            .any(|(i, p)| polkadot_paths.get(..i).is_some_and(|b| b.contains(p)))
    {
        return None;
    }
    Some(Manifest {
        entries: list(v, "entries")?
            .iter()
            .map(entry_of)
            .collect::<Option<_>>()?,
        natives,
        polkadot_paths,
        kem: list(v, "kem")?
            .iter()
            .map(|k| {
                Some(KemEntry {
                    ua: ua_of(k.get("ua")?)?,
                    version: k.get("version")?.as_u64()?,
                })
            })
            .collect::<Option<_>>()?,
        imports: list(v, "imports")?
            .iter()
            .map(import_of)
            .collect::<Option<_>>()?,
        // absent in a manifest without a key-locked import: none
        key_locked: match v.get("keyLocked") {
            None => vec![],
            Some(_) => list(v, "keyLocked")?
                .iter()
                .map(import_of)
                .collect::<Option<_>>()?,
        },
        // absent in a manifest written before T20c: none
        imported_uas: match v.get("importedUas") {
            None => vec![],
            Some(_) => list(v, "importedUas")?
                .iter()
                .map(imported_ua_of)
                .collect::<Option<_>>()?,
        },
        // absent in a manifest written before T16b: none
        pqz_held: match v.get("pqzHeld") {
            None => vec![],
            Some(_) => list(v, "pqzHeld")?
                .iter()
                .map(pqz_held_of)
                .collect::<Option<Vec<_>>>()
                // one seed, one use (MOK-0003)
                .filter(|l| {
                    !l.iter().any(|a| {
                        l.iter()
                            .any(|b| a.pqz_key_hash == b.pqz_key_hash && a.opening != b.opening)
                    })
                })?,
        },
        // absent when none was drawn here
        pqz_drawn: match v.get("pqzDrawn") {
            None => vec![],
            Some(_) => list(v, "pqzDrawn")?
                .iter()
                .map(ua_of)
                .collect::<Option<_>>()?,
        },
        pqz_backups,
        pqz_shares,
        backup_generation: v.get("backupGeneration")?.as_u64()?,
        backup_senders: list(v, "backupSenders")?
            .iter()
            .map(ua_of)
            .collect::<Option<_>>()?,
        // absent when zero (and in every manifest written before scaas-sdk T5); present, a non-zero index below 2^31
        bip85_next: match v.get("bip85Next") {
            None => 0,
            Some(n) => u32::try_from(n.as_u64()?)
                .ok()
                .filter(|n| *n > 0 && *n < derive::HARDENED)?,
        },
    })
}

fn pqz_held_of(v: &Value) -> Option<PqzHeldEntry> {
    let h = |k: &str| ua_of(v.get(k)?);
    let opening = match (v.get("chainUid"), v.get("token")) {
        (None, None) => None,
        (Some(c), Some(t)) => Some(PqzHeldOpening {
            chain_uid: ua_of(c)?,
            token: match t {
                Value::Null => None,
                t => Some(token_of(t.as_str()?)?),
            },
        }),
        _ => return None,
    };
    Some(PqzHeldEntry {
        ua: h("ua")?,
        version: v.get("version")?.as_u64()?,
        pqz_key_hash: h("pqzKeyHash")?,
        opening,
    })
}

/// A token's address, never zero (that is `offchain-shared`'s scope).
fn token_of(x: &str) -> Option<[u8; 20]> {
    from_hex(x)?.try_into().ok().filter(|t| *t != [0; 20])
}

/// A secret the wallet holds outside its derivations, by its label vault's and backup secret's label.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Held {
    /// `native-import:<network>:<n>`
    Import(ImportEntry),
    /// `native-import-locked:<network>:<n>` (the key lock): never in a backup or link payload
    Locked(ImportEntry),
    /// `pqz-held:<ua>:<version>:<pqzKeyHash>` (T16b), `…:<chainUid>:<token>` for an opening record (MOK-0001)
    Pqz(PqzHeldEntry),
}

impl Held {
    fn label(&self) -> String {
        match self {
            Held::Import(i) => format!("{IMPORT}{}:{}", i.network.name(), i.n),
            Held::Locked(i) => format!("{KEY_LOCKED}{}:{}", i.network.name(), i.n),
            Held::Pqz(p) => {
                let opening = p.opening.map_or(String::new(), |o| {
                    let token = o.token.map_or(SHARED.to_owned(), |t| to_hex(&t));
                    format!(":{}:{token}", to_hex(&o.chain_uid))
                });
                format!(
                    "{PQZ_HELD}{}:{}:{}{opening}",
                    to_hex(&p.ua),
                    p.version,
                    to_hex(&p.pqz_key_hash)
                )
            }
        }
    }

    /// `native-import:<network>:<n>`, `native-import-locked:<network>:<n>` (the same fields) or
    /// `pqz-held:<ua>:<version>:<pqzKeyHash>`, each field canonical (decimal; `0x` and 64 lower-case hex digits), else
    /// `Argument`.
    fn parse(label: &str) -> Result<Held> {
        let import = |r: &str| -> Result<ImportEntry> {
            let (net, n) = r.split_once(':').ok_or(Error::Argument)?;
            Ok(ImportEntry {
                network: Network::from_name(net).ok_or(Error::Argument)?,
                n: n.parse().map_err(|_| Error::Argument)?,
            })
        };
        let h = if let Some(r) = label.strip_prefix(IMPORT) {
            Held::Import(import(r)?)
        } else if let Some(r) = label.strip_prefix(KEY_LOCKED) {
            Held::Locked(import(r)?)
        } else {
            let r = label.strip_prefix(PQZ_HELD).ok_or(Error::Argument)?;
            let h32 = |x: &str| from_hex(x).and_then(|b| <[u8; 32]>::try_from(b).ok());
            let p = || {
                let mut f = r.split(':');
                Some(PqzHeldEntry {
                    ua: h32(f.next()?)?,
                    version: f.next()?.parse().ok()?,
                    pqz_key_hash: h32(f.next()?)?,
                    opening: match f.next() {
                        None => None,
                        Some(c) => Some(PqzHeldOpening {
                            chain_uid: h32(c)?,
                            token: match f.next()? {
                                SHARED => None,
                                t => Some(token_of(t)?),
                            },
                        }),
                    },
                })
            };
            Held::Pqz(p().ok_or(Error::Argument)?)
        };
        (h.label() == label).then_some(h).ok_or(Error::Argument)
    }

    /// Its secret, if the manifest lists it and the arena holds it, else `Argument` (a `pqz-held:` secret on a build without
    /// `pqz` too; a key-locked import under its plain label, so no seed-wide vault holds it again).
    fn secret(&self, a: &Arena, m: &Manifest) -> Result<Zeroizing<Vec<u8>>> {
        let id = match self {
            Held::Import(i) => {
                (m.imports.contains(i) && !m.key_locked.contains(i)).then_some(KeyId::Import(i.n))
            }
            Held::Locked(i) => m.imports.contains(i).then_some(KeyId::Import(i.n)),
            #[cfg(feature = "pqz")]
            Held::Pqz(p) => m.pqz_held.contains(p).then(|| p.key_id()),
            #[cfg(not(feature = "pqz"))]
            Held::Pqz(_) => None,
        };
        let s = id.and_then(|id| a.secret(id)).ok_or(Error::Argument)?;
        // an opening record's slot is `seed32 ‖ openKemSeed`: the seed alone leaves the arena, the second is derived from it
        let s = match self {
            Held::Pqz(p) if p.opening.is_some() => s.get(..32).ok_or(Error::Argument)?,
            _ => s,
        };
        Ok(Zeroizing::new(s.to_vec()))
    }
}

/// Every secret the manifest lists outside the derivations: the imported keys (key-locked ones as such), then the rebuilt
/// PQZ keys.
fn held(m: &Manifest) -> impl Iterator<Item = Held> + '_ {
    m.imports
        .iter()
        .map(|i| {
            if m.key_locked.contains(i) {
                Held::Locked(*i)
            } else {
                Held::Import(*i)
            }
        })
        .chain(m.pqz_held.iter().copied().map(Held::Pqz))
}

/// The marker of a restore that may install an older backup over newer state, passed after the user confirmed it (spec §6.3;
/// clientkeys `allowRollback: true`).
#[derive(Clone, Copy, Debug)]
pub struct AllowRollback;

/// `BackupPayload` (spec §8.4): every secret `Zeroizing`.
pub(super) struct BackupPayload {
    generation: u64,
    entropy: Zeroizing<Vec<u8>>,
    secrets: Vec<(Held, Zeroizing<Vec<u8>>)>,
    entries: Vec<ManifestEntry>,
    /// `manifest.importedUas` (T20c): written only when not empty.
    imported_uas: Vec<ImportedUaEntry>,
    /// `manifest.pqzBackups`, `manifest.pqzShares` (MOK-0005): each written only when not empty.
    pqz_backups: Vec<PqzBackupRecord>,
    pqz_shares: Vec<KeptPqzShare>,
}

impl BackupPayload {
    /// What the wallet's backup and link carry of the open arena `a` and the manifest `m`: `Argument` while a key `m` lists is not
    /// held.
    fn of(a: &Arena, m: &Manifest) -> Result<BackupPayload> {
        // key-locked keys left out (user-profiles spec §7.4), with their imported UAs
        let secrets = held(m)
            .filter(|h| !matches!(h, Held::Locked(_)))
            .map(|h| Ok((h, h.secret(a, m)?)))
            .collect::<Result<Vec<_>>>()?;
        // each listed imported UA with the id its secret gives (the manifest is never a trust anchor)
        let imported_uas = m
            .imported_uas
            .iter()
            .filter(|e| !m.key_locked.contains(&e.source))
            .map(|e| {
                let (_, s) = secrets
                    .iter()
                    .find(|(h, _)| *h == Held::Import(e.source))
                    .ok_or(Error::Argument)?;
                Ok(ImportedUaEntry {
                    ua: imported_ua(e.kind, s)?,
                    ..*e
                })
            })
            .collect::<Result<Vec<_>>>()?;
        Ok(BackupPayload {
            generation: m.backup_generation,
            entropy: Zeroizing::new(a.entropy()?.to_vec()),
            secrets,
            entries: m.entries.clone(),
            imported_uas,
            pqz_backups: m.pqz_backups.clone(),
            pqz_shares: m.pqz_shares.clone(),
        })
    }

    /// The bytes of a payload of `a` and `m` but for the kept shares: what the wallet's own entries take (MOK-0005 item 2).
    #[cfg(feature = "pqz")]
    pub(super) fn own_len(a: &Arena, m: &Manifest) -> Result<usize> {
        let mut p = Self::of(a, m)?;
        p.pqz_shares.clear();
        Ok(p.to_json().len())
    }

    /// `{v, generation, entropy, secrets: [{label, bytes}], manifest: {entries: [{kind, account, index, ua}]}}`, the bytes
    /// base64url: clientkeys `encodeBackup`'s bytes.
    fn to_json(&self) -> Zeroizing<String> {
        // the parts first (each its own exact buffer, the secret ones wiped), then one buffer of their summed size: a buffer
        // that grew would free its earlier copy unwiped (T21 L32)
        let mut parts: Vec<Zeroizing<String>> = Vec::with_capacity(4 + 4 * self.secrets.len());
        parts.push(Zeroizing::new(format!(
            "{{\"v\":1,\"generation\":{},\"entropy\":\"",
            self.generation
        )));
        parts.push(Zeroizing::new(Base64UrlUnpadded::encode_string(
            &self.entropy,
        )));
        parts.push(Zeroizing::new("\",\"secrets\":[".into()));
        for (n, (e, b)) in self.secrets.iter().enumerate() {
            parts.push(Zeroizing::new(format!(
                "{}{}\",\"bytes\":\"",
                if n == 0 {
                    "{\"label\":\""
                } else {
                    ",{\"label\":\""
                },
                e.label()
            )));
            parts.push(Zeroizing::new(Base64UrlUnpadded::encode_string(b)));
            parts.push(Zeroizing::new("\"}".into()));
        }
        let mut tail = format!(
            "],\"manifest\":{{\"entries\":[{}",
            self.entries
                .iter()
                .map(entry_json)
                .collect::<Vec<_>>()
                .join(",")
        );
        if !self.imported_uas.is_empty() {
            tail.push_str("],\"importedUas\":[");
            tail.push_str(
                &self
                    .imported_uas
                    .iter()
                    .map(imported_ua_json)
                    .collect::<Vec<_>>()
                    .join(","),
            );
        }
        tail.push(']');
        tail.push_str(&backups_json(&self.pqz_backups, &self.pqz_shares));
        tail.push_str("}}");
        parts.push(Zeroizing::new(tail));
        let mut s = Zeroizing::new(String::with_capacity(parts.iter().map(|p| p.len()).sum()));
        parts.iter().for_each(|p| s.push_str(p));
        s
    }

    /// `Argument` for anything malformed (owner 2026-11-05): `v` ≠ 1, an entropy of other than 16, 20, 24, 28 or 32 bytes, a
    /// secret of another label than `native-import:` or `pqz-held:`, an entry out of range; an `importedUas` present but empty
    /// (absent is the canonical form), an entry whose `source` names no `native-import:` secret of the payload, names one twice,
    /// or whose `ua` is not the id that secret gives under `kind` (recomputed, never trusted; T20c). The JSON's strings are wiped
    /// after the read.
    fn from_json(pt: &[u8]) -> Result<BackupPayload> {
        let mut v = bounded::json(pt, super::seal::MAX_PT, PAYLOAD_DEPTH)?;
        let p = parse_payload(&v);
        bounded::wipe(&mut v);
        p.ok_or(Error::Argument)
    }
}

fn parse_payload(v: &Value) -> Option<BackupPayload> {
    let b64 = |x: &Value| {
        Base64UrlUnpadded::decode_vec(x.as_str()?)
            .ok()
            .map(Zeroizing::new)
    };
    if v.get("v")?.as_u64()? != 1 {
        return None;
    }
    let entropy = b64(v.get("entropy")?).filter(|e| SEED_LENGTHS.contains(&e.len()))?;
    let secrets = match v.get("secrets") {
        None => vec![],
        Some(l) => l
            .as_array()?
            .iter()
            .map(|s| {
                // the payload has no key-locked form (user-profiles spec §7.4)
                Some((
                    Held::parse(s.get("label")?.as_str()?)
                        .ok()
                        .filter(|h| !matches!(h, Held::Locked(_)))?,
                    b64(s.get("bytes")?)?,
                ))
            })
            .collect::<Option<_>>()?,
    };
    let m = v.get("manifest")?;
    let entries = list(m, "entries")?
        .iter()
        .map(entry_of)
        .collect::<Option<_>>()?;
    let imported_uas: Vec<ImportedUaEntry> = match m.get("importedUas") {
        None => vec![],
        Some(_) => list(m, "importedUas")?
            .iter()
            .map(imported_ua_of)
            .collect::<Option<_>>()?,
    };
    if m.get("importedUas").is_some() && imported_uas.is_empty() {
        return None;
    }
    for (i, e) in imported_uas.iter().enumerate() {
        let (_, secret) = secrets.iter().find(|(h, _)| *h == Held::Import(e.source))?;
        // one secret under two sources is two entries of one `ua` (allowed); one source twice is not
        if imported_uas.iter().take(i).any(|x| x.source == e.source)
            || imported_ua(e.kind, secret).ok()? != e.ua
        {
            return None;
        }
    }
    let (pqz_backups, pqz_shares) = backups_of(m)?;
    Some(BackupPayload {
        generation: v.get("generation")?.as_u64()?,
        entropy,
        secrets,
        entries,
        imported_uas,
        pqz_backups,
        pqz_shares,
    })
}

/// The UA `seed` derives at entry `e`'s `kind` / `account` / `index` (the secret dropped here).
pub(super) fn entry_ua(seed: &[u8; 64], e: &ManifestEntry) -> Result<[u8; 32]> {
    let (_secret, key_data) =
        derive::ua_key(e.kind, derive::ua_secret(seed, e.kind, e.account, e.index)?)?;
    Ok(derive_ua(e.kind, &key_data, false)?)
}

/// Whether the payload's entropy (with `bip39_passphrase`) derives `sender` at the manifest entry naming it.
fn derives_sender(p: &BackupPayload, sender: &[u8; 32], bip39_passphrase: &str) -> bool {
    let Some(e) = p.entries.iter().find(|e| e.ua == *sender) else {
        return false;
    };
    seed_of(&p.entropy, bip39_passphrase)
        .and_then(|seed| entry_ua(&seed, e))
        .ok()
        == Some(*sender)
}

impl Wallet {
    /// The public manifest (kept by `lock()`).
    pub fn manifest(&self) -> Manifest {
        self.store.manifest()
    }

    /// How many imported keys [`Wallet::backup_seal`] and [`Wallet::link_seal`] leave out: the key-locked ones (user-profiles
    /// spec §7.4: the payload has no key-locked form), held or not.
    pub fn backup_left_out(&self) -> usize {
        held(&self.store.manifest())
            .filter(|h| matches!(h, Held::Locked(_)))
            .count()
    }

    /// Records `ua` as a UA whose backups this wallet agreed to hold (the restore's approved sender set).
    pub fn add_backup_sender(&self, ua: [u8; 32]) {
        self.store.note(|m| {
            if !m.backup_senders.contains(&ua) {
                m.backup_senders.push(ua);
            }
        });
    }

    /// `(index, ua)` of the UA keys `kind` of `account` at indices `0..gap` (BIP-44 style, gap 20; index 0 alone for the
    /// EIP-2333 kinds `0x0104`–`0x0107`), derived and dropped: nothing is stored or written to the manifest. The registry scan
    /// is the caller's. `Argument` for `gap > 1024`, an account ≥ 2^31 or a kind with no UA of its own (`0x0110`, `0x0112`, `0x0121`).
    pub fn discover_candidates(
        &self,
        kind: u16,
        account: u32,
        gap: u32,
    ) -> Result<Vec<(u32, [u8; 32])>> {
        if gap > GAP_MAX || matches!(kind, 0x0110 | 0x0112 | 0x0121) {
            return Err(Error::Argument);
        }
        let n = if (0x0104..=0x0107).contains(&kind) {
            gap.min(1)
        } else {
            gap
        };
        self.store.with_seed(|seed| {
            (0..n)
                .map(|i| {
                    let (_secret, key_data) =
                        derive::ua_key(kind, derive::ua_secret(seed, kind, account, i)?)?;
                    Ok((i, derive_ua(kind, &key_data, false)?))
                })
                .collect()
        })
    }

    /// Imports an existing key of `network` (a 32-byte secp256k1 secret for `evm`, `cosmos`, `hedera_ecdsa`; a 32-byte ed25519
    /// seed for the others): stored as `native-import:<network>:<n>` (`n` the next free number), tagged with its network,
    /// listed in the manifest and the backup. `Argument` for another length or an invalid secret; `WalletLocked` while locked.
    // ponytail: raw 32-byte secrets only; a Stellar `S…` strkey or a 64-byte Solana keypair is the caller's to split.
    pub fn import_native_key(&self, network: Network, secret: &[u8]) -> Result<NativeKey> {
        let n = self.import_at(network, None, secret, false)?;
        self.imported_key(network, n)
    }

    /// Drops import `n` of `network` from this session (plan W3, user-profiles spec §7.4: `lock_key`): its secret and its
    /// vaults' DEKs wiped, listed and marked as before, so it opens again only by a vault of it (a key-locked one by its
    /// passphrase). `Argument` for an import the manifest does not list, `WalletLocked` while locked.
    pub fn forget_import(&self, network: Network, n: u32) -> Result<()> {
        self.store.with_all(|a, m| {
            let e = ImportEntry { network, n };
            if !m.imports.contains(&e) {
                return Err(Error::Argument);
            }
            a.forget_import(&e);
            Ok(())
        })
    }

    /// Imported key `n`, only for the network it was imported for (CLI-SGN-0011): `Argument` for another network or an unknown
    /// `n`. Its `index()` is `n`.
    pub fn imported_key(&self, network: Network, n: u32) -> Result<NativeKey> {
        if !self
            .store
            .manifest()
            .imports
            .contains(&ImportEntry { network, n })
        {
            return Err(Error::Argument);
        }
        let (secret, public_key) = self.store.key(KeyId::Import(n), |_| Err(Error::Argument))?;
        Ok(NativeKey {
            network,
            index: n,
            coin_type: None,
            change: 0,
            public_key,
            secret,
        })
    }

    /// The UA of imported key `n` of `network` (T20c, owner 2026-11-08, the CLI-SGN-0029 Change): `kind` must be the derived kind of
    /// its own scheme (`secp256k1` `0x0108` for `evm`, `cosmos`, `hedera_ecdsa`; `ed25519` `0x0102` for the others), every
    /// other kind `Argument` (`bip340` included: one key, one scheme); the import must be listed and held, as
    /// [`Wallet::imported_key`]. Its id is `keccak256(TAG(kind) ‖ key_data)` recomputed from the held secret (a separate account
    /// from the native id), written to the manifest's `importedUas` under the import's label (replacing a listed entry of that
    /// `source`), never to `entries`. The handle reads the import's slot (no second copy); `lock()` revokes it; account and index
    /// `u32::MAX`; it signs `sign_ua` / `sign_member` only (no raw digest), holds no KEM key (`KemHolder`) and signs no backup or
    /// link container (`Argument`). `WalletLocked` while locked.
    pub fn imported_ua_key(&self, network: Network, n: u32, kind: u16) -> Result<UaKey> {
        let source = ImportEntry { network, n };
        if Some(kind) != network.scheme_kind() || !self.store.manifest().imports.contains(&source) {
            return Err(Error::Argument);
        }
        let (secret, _) = self.store.key(KeyId::Import(n), |_| Err(Error::Argument))?;
        let key_data = secret.with(|s| derive::ua_key_data(kind, s))??;
        let ua = derive_ua(kind, &key_data, false)?;
        self.store
            .note(|m| m.set_imported_ua(ImportedUaEntry { kind, source, ua }));
        Ok(UaKey {
            kind,
            account: u32::MAX,
            index: u32::MAX,
            key_data,
            ua: Some(ua),
            secret,
            imported: true,
        })
    }

    /// `secret` as import `n` of `network` (`None`: the next free number, picked under the store's write lock, so two imports at
    /// once get two numbers): already held with the same bytes, a no-op; listed (a manifest vault opened first) and not held,
    /// installed; another network or other bytes under the same `n`: `Argument`; `locked`: also marked key-locked, in the
    /// same write; not `locked` for an import the manifest marks key-locked: `Argument`, nothing held. Returns `n`.
    fn import_at(
        &self,
        network: Network,
        n: Option<u32>,
        secret: &[u8],
        locked: bool,
    ) -> Result<u32> {
        // the native networks of NATIVE_NETWORKS have no import (ua-rs-native spec §4.1)
        if secret.len() != 32 || network.scheme_kind().is_none() {
            return Err(Error::Argument);
        }
        let public = derive::native_public(network, secret)?;
        self.store.with_all(|a, m| {
            let n = n.unwrap_or_else(|| {
                m.imports
                    .iter()
                    .map(|i| i.n.saturating_add(1))
                    .max()
                    .unwrap_or(0)
            });
            let e = ImportEntry { network, n };
            if m.imports
                .iter()
                .any(|i| i.n == e.n && i.network != e.network)
            {
                return Err(Error::Argument);
            }
            // a key-locked import opens by its own passphrase only, never from its plain vault (CLI-UPR-0024, review B-1)
            if !locked && m.key_locked.contains(&e) {
                return Err(Error::Argument);
            }
            match a.secret(KeyId::Import(e.n)) {
                Some(s) if s == secret => {}
                Some(_) => return Err(Error::Argument),
                None => a.insert(KeyId::Import(e.n), secret, public)?,
            }
            if !m.imports.contains(&e) {
                m.imports.push(e);
            }
            if locked {
                m.lock_import(e);
            }
            Ok(n)
        })
    }

    /// A vault of label `manifest` (the manifest JSON), `native-import:<network>:<n>` (that imported key),
    /// `native-import-locked:<network>:<n>` (that imported key under its own passphrase, a pin envelope only: `prf` given is
    /// `Argument`; the import is then marked key-locked and its plain label refused) or `pqz-held:<ua>:<version>:<pqzKeyHash>`
    /// (that rebuilt PQZ key's `seed32`, T16b), as [`Wallet::seal_vault`]; `Argument` for another label or a key the wallet
    /// does not hold.
    /// The new vault's DEK is held in the arena while it is open (scaas-sdk spec §6.10), for [`Wallet::reseal_label_vault`].
    pub fn seal_label_vault(
        &self,
        label: &str,
        vault_passphrase: &str,
        prf: Option<&PrfEnvelope>,
    ) -> Result<Vault> {
        let _lease = self.store.lease(); // the secret's copy, through the seal (T21 L82)
        let secret = self.label_secret(label)?;
        super::store::copied();
        let (vault, dek) =
            Vault::seal_dek(&self.vault_id()?, label, &secret, vault_passphrase, prf)?;
        self.hold_dek(&dek, &vault);
        if let Ok(Held::Locked(e)) = Held::parse(label) {
            self.store.note(|m| m.lock_import(e));
        }
        Ok(vault)
    }

    /// The label vault `label` re-sealed under the DEK this wallet holds for it, with what the wallet holds now under that label
    /// (the manifest as it stands, an imported key, a rebuilt PQZ key), a fresh IV and both envelopes as they were (clientkeys
    /// `resealData`; scaas-sdk spec §6.10): a change made in a session opened by passphrase, passkey or platform secret persists
    /// without asking for the passphrase, and the PRF envelope survives. The DEK is held from [`Wallet::open_label_vault`] or
    /// [`Wallet::seal_label_vault`] until `lock()`: `Argument` for a label it holds none for (after a `lock()` too, until the
    /// vault is opened again), `WalletLocked` while locked. A key-locked label is `Argument`: a seed-wide re-seal skips it
    /// (user-profiles spec §7.4).
    pub fn reseal_label_vault(&self, label: &str) -> Result<Vault> {
        if key_locked(label) {
            return Err(Error::Argument);
        }
        let _lease = self.store.lease();
        let secret = self.label_secret(label)?;
        super::store::copied();
        self.store.with_all(|a, _| {
            let (dek, vault) = a.dek(label).ok_or(Error::Argument)?;
            let vault = vault.with_data(&dek, &secret)?;
            a.resealed(vault.clone())?;
            Ok(vault)
        })
    }

    /// What a label vault holds: the manifest's JSON, or the held key's secret.
    fn label_secret(&self, label: &str) -> Result<Zeroizing<Vec<u8>>> {
        if label == "manifest" {
            Ok(Zeroizing::new(self.manifest().to_json().into_bytes()))
        } else {
            let h = Held::parse(label)?;
            self.store.with_all(|a, m| h.secret(a, m))
        }
    }

    /// `WalletMismatch` for a label vault of another seed (another vault id; scaas-sdk T13b ruling 3); a wallet without an id
    /// yet (never sealed, not opened from a seed vault) takes the vault's.
    fn same_vault_id(&self, vault: &Vault) -> Result<()> {
        if *self.vault_id.get_or_init(|| vault.id().to_owned()) != vault.id() {
            return Err(Error::WalletMismatch);
        }
        Ok(())
    }

    /// Holds `dek` for `vault` while the arena is open (nothing while locked).
    fn hold_dek(&self, dek: &[u8; 32], vault: &Vault) {
        let _ = self.store.with_all(|a, _| a.hold_dek(dek, vault.clone()));
    }

    /// Opens a vault of [`Wallet::seal_label_vault`] into this wallet: `manifest` replaces the manifest (while unlocked only
    /// if this wallet's seed derives its first entry's UA, it names each held import under that import's network and it
    /// keeps each held import's key-lock mark, else
    /// `WalletMismatch` and the manifest stays as it was; locked, the next unlock checks it), `native-import:…`
    /// installs that key (`Argument` for a key the manifest marks key-locked), `native-import-locked:…` installs it marked key-locked (its own passphrase only: the vault has no
    /// PRF envelope), `pqz-held:…` installs that PQZ key only if its `seed32` gives a key of the label's `pqzKeyHash`
    /// (`Argument` otherwise, nothing held; `KindUnavailable` on a build without `pqz`). `Argument` for another label (the
    /// seed vault opens with [`Wallet::open_vault`]); errors of the vault as [`Wallet::open_vault`].
    /// The vault's DEK is held in the arena while it is open (scaas-sdk spec §6.10), for [`Wallet::reseal_label_vault`].
    pub fn open_label_vault(&self, vault: &Vault, unlock: Unlock) -> Result<()> {
        self.same_vault_id(vault)?;
        if vault.label() == "manifest" {
            let (secret, dek) = vault.open_dek(unlock)?;
            self.store.set_manifest(Manifest::from_json(&secret)?)?;
            self.hold_dek(&dek, vault);
            return Ok(());
        }
        let h = Held::parse(vault.label())?;
        let (secret, dek) = vault.open_dek(unlock)?;
        self.install_held(h, &secret)?;
        self.hold_dek(&dek, vault);
        Ok(())
    }

    /// Keeps the PRF key-encryption key of `output` (a passkey's PRF output or a platform secret) in the arena until `lock()`
    /// (scaas-sdk spec §6.10, owner 2026-11-18 (b)): derived once, never returned; [`Wallet::open_label_vault_retained`] opens
    /// the seed's other vaults with it on first use, so the unlock is not asked again. Stated exposure: it opens every vault of
    /// the seed. `WalletLocked` while locked.
    pub fn retain_prf_key(&self, output: &[u8; 32]) -> Result<()> {
        let kek = super::vault::prf_key(output)?;
        self.store.with_all(|a, _| a.hold_prf_kek(&kek))
    }

    /// [`Wallet::open_label_vault`] through the vault's PRF envelope with the key [`Wallet::retain_prf_key`] kept: `Argument`
    /// when none is kept, the vault has no PRF envelope or is key-locked (never opened by the seed's key, user-profiles spec
    /// §7.4), `VaultOpen` for a vault of another key, `WalletLocked` while locked.
    pub fn open_label_vault_retained(&self, vault: &Vault) -> Result<()> {
        if key_locked(vault.label()) {
            return Err(Error::Argument);
        }
        self.same_vault_id(vault)?;
        let kek = self
            .store
            .with_arena(|a| a.prf_kek().ok_or(Error::Argument))?;
        let (secret, dek) = vault.open_dek_prf_kek(&kek)?;
        if vault.label() == "manifest" {
            self.store.set_manifest(Manifest::from_json(&secret)?)?;
        } else {
            self.install_held(Held::parse(vault.label())?, &secret)?;
        }
        self.hold_dek(&dek, vault);
        Ok(())
    }

    /// Whether label vault `label` is open in this wallet's arena (opened or sealed since the last unlock); false while locked.
    pub fn label_open(&self, label: &str) -> bool {
        self.store
            .with_arena(|a| Ok(a.holds_label(label)))
            .unwrap_or(false)
    }

    fn install_held(&self, h: Held, secret: &[u8]) -> Result<()> {
        match h {
            Held::Import(e) => self
                .import_at(e.network, Some(e.n), secret, false)
                .map(|_| ()),
            Held::Locked(e) => self
                .import_at(e.network, Some(e.n), secret, true)
                .map(|_| ()),
            Held::Pqz(p) => self.install_pqz_held(p, secret),
        }
    }

    /// `seed32` as the held PQZ key `p`: held only if its key hashes to `p.pqz_key_hash`, then listed. `Argument` for a key the
    /// manifest lists for another use.
    #[cfg(feature = "pqz")]
    fn install_pqz_held(&self, p: PqzHeldEntry, seed32: &[u8]) -> Result<()> {
        let seed: &[u8; 32] = seed32.try_into().map_err(|_| Error::Argument)?;
        self.store.manifest().one_use(&p.pqz_key_hash, p.opening)?;
        match p.opening {
            None => crate::facade::pqz::install(&self.store, seed, &p.pqz_key_hash).map(|_| ())?,
            Some(_) => crate::pqz3k::install_held(&self.store, seed, &p, None)?,
        }
        self.store.note(|m| m.add_pqz_held(p));
        Ok(())
    }
    #[cfg(not(feature = "pqz"))]
    fn install_pqz_held(&self, _: PqzHeldEntry, _: &[u8]) -> Result<()> {
        Err(Error::KindUnavailable)
    }

    /// The backup of this wallet (spec §6.3, §8.4): `backup_generation` raised once, then one container `scaas/backup/v1` per
    /// recipient of `BackupPayload {v: 1, generation, entropy, secrets, manifest: {entries}}` (the entropy at its own length,
    /// the imported keys but the key-locked ones, [`Wallet::backup_left_out`], the UA entries with `sender`'s), signed by `sender`, a UA key of this wallet of a kind that signs
    /// containers (`Argument` otherwise, or for no recipient); `created` the clock. The BIP-39 passphrase is never in it.
    // ponytail: the payload is built once for every recipient; per-recipient generations if a holder ever needs its own.
    pub fn backup_seal(
        &self,
        sender: &UaKey,
        recipients: &[Recipient],
    ) -> Result<Vec<SealedContainer>> {
        if recipients.is_empty() {
            return Err(Error::Argument);
        }
        let created = now()?;
        // review A2-6: every recipient's key checked before the generation is raised (a refused backup raises none)
        recipients.iter().try_for_each(Recipient::check)?;
        let _lease = self.store.lease(); // the payload's copies, through the seals (T21 L82)
        let pt = self.payload(sender, true)?;
        super::store::copied();
        let signer = ContainerSigner::Key(sender);
        recipients
            .iter()
            .map(|r| seal_container(r, PURPOSE_BACKUP, &signer, created, pt.as_bytes(), None))
            .collect()
    }

    /// The link container of this wallet to a new device's session (spec §6.3, C-11; owner 2026-11-06), what
    /// [`Wallet::from_link`] opens: `scaas/link/v1` to the session's ephemeral key `session_kem_pk` (the recipient
    /// `keccak256(kemPk)`), the `short_code` the new device shows in the `aad`, `created` the clock (the session's window is the
    /// opener's check), signed by `sender` as [`Wallet::backup_seal`]'s, over the same `BackupPayload` (the entropy, the
    /// imported keys, the manifest entries with `sender`'s, the current `backup_generation`: a link raises none). `Argument`
    /// for a sender of another wallet or of a kind that does not sign containers, or an empty short code; `KemCheck` for the
    /// key; `WalletLocked` while locked. The BIP-39 passphrase is never in it. The short code does not protect the payload
    /// against a swapped key: `session_kem_pk` must reach this device over an authenticated channel (a direct QR scan of the new
    /// device's screen), never a relay, deep link or pasted string (CLI-UAL-0012, owner 2026-11-16).
    pub fn link_seal(
        &self,
        sender: &UaKey,
        session_kem_pk: &[u8],
        short_code: &str,
    ) -> Result<SealedContainer> {
        self.link_seal_with(sender, session_kem_pk, short_code, now()?, kem_encaps)
    }

    fn link_seal_with(
        &self,
        sender: &UaKey,
        session_kem_pk: &[u8],
        short_code: &str,
        created: u64,
        encaps: impl FnOnce(&[u8]) -> Result<Encapsulated>,
    ) -> Result<SealedContainer> {
        let _lease = self.store.lease(); // the payload's copies, through the seal (T21 L82)
        let pt = self.payload(sender, false)?;
        super::store::copied();
        let r = Recipient::ephemeral(session_kem_pk);
        seal_container_with(
            &r,
            PURPOSE_LINK,
            &ContainerSigner::Key(sender),
            created,
            pt.as_bytes(),
            Some(short_code),
            encaps,
        )
    }

    /// The `BackupPayload` of this wallet with `sender` (a container key of this wallet) in its entries; `raise`: a backup
    /// raises `backup_generation` first.
    fn payload(&self, sender: &UaKey, raise: bool) -> Result<Zeroizing<String>> {
        // an imported key's UA is never a sender (the restore derives the sender from the entropy) and never in `entries`
        // (account and index u32::MAX would make the manifest's first entry unreadable at the next unlock): refused first (T20c)
        if sender.imported {
            return Err(Error::Argument);
        }
        let ua = sender
            .ua
            .filter(|_| is_sender_kind(sender.kind) && sender.secret.of_store(&self.store))
            .ok_or(Error::Argument)?;
        self.store.with_all(|a, m| {
            let mut p = BackupPayload::of(a, m)?;
            m.add_ua(sender.kind, sender.account, sender.index, ua);
            if raise {
                m.backup_generation = m.backup_generation.checked_add(1).ok_or(Error::Argument)?;
            }
            p.entries.clone_from(&m.entries);
            p.generation = m.backup_generation;
            Ok(p.to_json())
        })
    }

    /// The wallet a backup container carries (spec §6.3, C-03, C-11): `expect.purpose` must be `scaas/backup/v1`
    /// (`Argument`); [`KemKeyPair::open_container`]'s acceptance; the payload (`Argument` if malformed); its entropy (with
    /// `bip39_passphrase`, never carried) must derive `sender.ua` at the manifest entry naming it (`ContainerSender`: the backup
    /// is the sender's own wallet). Over `current`, a wallet holding `sender.ua` in its manifest: an older generation is
    /// `BackupRollback` unless `rollback` is [`AllowRollback`], an equal one installs nothing (`Ok(None)`). Otherwise the new
    /// wallet: the entropy, the imported keys, the manifest entries, `backup_generation` = the payload's. **No replay
    /// protection** beyond the generation: an archived backup still opens.
    #[allow(clippy::too_many_arguments)]
    pub fn restore_backup(
        recipient: &KemKeyPair,
        c: &SealedContainer,
        expect: &ContainerExpect,
        members: &Members,
        msig_current: &Current,
        accepted: Option<&Accepted>,
        current: Option<&Wallet>,
        rollback: Option<AllowRollback>,
        bip39_passphrase: &str,
    ) -> Result<Option<Wallet>> {
        super::store::cleared(|| {
            if expect.purpose != PURPOSE_BACKUP {
                return Err(Error::Argument);
            }
            let p = BackupPayload::from_json(&recipient.open_container(
                c,
                expect,
                members,
                msig_current,
                accepted,
            )?)?;
            if !derives_sender(&p, &c.sender_ua, bip39_passphrase) {
                return Err(Error::ContainerSender);
            }
            if let Some(m) = current
                .map(Wallet::manifest)
                .filter(|m| m.entries.iter().any(|e| e.ua == c.sender_ua))
            {
                if p.generation < m.backup_generation && rollback.is_none() {
                    return Err(Error::BackupRollback);
                }
                if p.generation == m.backup_generation {
                    return Ok(None);
                }
            }
            install(p, bip39_passphrase).map(Some)
        })
    }
}

/// The wallet of a payload: the entropy, the imported keys, the manifest entries and the generation.
fn install(p: BackupPayload, bip39_passphrase: &str) -> Result<Wallet> {
    let w = Wallet::from_entropy(&p.entropy, bip39_passphrase)?;
    for (h, secret) in &p.secrets {
        w.install_held(*h, secret)?;
    }
    w.store.note(|m| {
        m.entries = p.entries.clone();
        m.imported_uas = p.imported_uas.clone();
        m.pqz_backups = p.pqz_backups.clone();
        m.pqz_shares = p.pqz_shares.clone();
        m.backup_generation = p.generation;
    });
    Ok(w)
}

/// The wallet of a link payload (the same `BackupPayload`; [`Wallet::from_link`]): its entropy (with `bip39_passphrase`) must
/// derive `sender` at the entry naming it, as [`Wallet::restore_backup`]'s (`ContainerSender`).
pub(super) fn install_link(pt: &[u8], sender: &[u8; 32], bip39_passphrase: &str) -> Result<Wallet> {
    super::store::cleared(|| {
        let p = BackupPayload::from_json(pt)?;
        if !derives_sender(&p, sender, bip39_passphrase) {
            return Err(Error::ContainerSender);
        }
        install(p, bip39_passphrase)
    })
}

/// Test-only (feature `vectors`): the link seal at a given clock, `m` and `e`.
#[cfg(feature = "vectors")]
impl Wallet {
    #[allow(clippy::too_many_arguments)]
    pub fn vectors_link_seal(
        &self,
        sender: &UaKey,
        session_kem_pk: &[u8],
        short_code: &str,
        created: u64,
        m: &[u8; 32],
        e: &[u8; 32],
    ) -> Result<SealedContainer> {
        self.link_seal_with(sender, session_kem_pk, short_code, created, |k| {
            super::kem::vectors_encaps(k, m, e)
        })
    }
}

/// Test-only (feature `vectors`): a backup payload read and written back.
#[cfg(feature = "vectors")]
pub fn vectors_backup_payload(pt: &[u8]) -> Result<Zeroizing<String>> {
    Ok(BackupPayload::from_json(pt)?.to_json())
}
