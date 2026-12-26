// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The backup of the PQZ key an operator holds for an `msig`'s record with the opening, around CLI-SGN-0047's unchanged format
//! (MOK-0005; spec docs/superpowers/specs/2026-12-23-pqz-msig-opening-keys.md; `facade::pqz_backup`): the shares go to members of the
//! structure in force whose KEM records were checked; the operator's wallet records each backup; a member's wallet keeps a share
//! with the registry it came with and seals it again only to a listed rebuilder; a rebuild installs the key only for the record
//! an agreed read shows. This library reads nothing: every read is the caller's, and one that no strict majority gave is refused.
//! UNAUDITED.
use super::kem::stored_kem_key;
use super::manifest::{BackupPayload, KeptPqzShare, PqzBackupName, PqzBackupRecord, RegistryId};
use super::seal::{now, Recipient, SealedContainer, MAX_PT};
use super::{Error, KemKeyPair, KemRecord, PqzHeldEntry, RecipientId, Result, UaKey, Wallet};
use crate::facade::pqz_backup::{
    combine_shares, deal, open_share_from, os_coeffs, PqzSeedBackup, Share, ShareHeader,
};
use crate::pqz3k::{GroupRecord, HeldOpeningKey, Reads};
use crate::ua_portable::{slot_enabled, MsigStructure};
use zeroize::Zeroizing;

const MSIG: u16 = 0x0120;
/// An `msig` has at most 16 members (CTR-UA-0009), and a backup one share per member.
const N_MAX: usize = 16;
/// Half of a backup payload is the wallet's own entries', half the shares' it keeps for others.
const HALF: usize = MAX_PT / 2;
/// A signer's shares for one group kept without asking.
const SHARES_ASKED: usize = 8;

/// The notice of a backup with `k` = 1: any one share is the key.
pub const EACH_SHARE_IS_THE_KEY: &str = "PqzEachShareIsTheKey";
/// The notice of a rebuilt key (MOK-0004): the former operator and the holders of `k` shares can still read and prove under that
/// version, so the group should rotate to a new one soon.
pub const REBUILT_KEY_ROTATE: &str = "PqzRebuiltKeyRotate";

/// A listed member's current KEM record, of the same read as the group's structure.
#[derive(Clone, Copy, Debug)]
pub struct MemberKem<'a> {
    pub ua: [u8; 32],
    pub version: u64,
    pub record: &'a KemRecord,
}

/// An `msig` on one registry as the wallet read it at one block: `msigOf`, `msigStateOf`, its members' KEM records, and which key
/// hashes it used (`pqzKeyUsed`).
#[derive(Clone, Copy, Debug)]
pub struct GroupRead<'a> {
    pub registry: RegistryId,
    pub ua: [u8; 32],
    /// The CTR-UA-0009 bytes in force: every slot, the disabled ones included.
    pub structure: &'a [u8],
    pub version: u64,
    /// Bit `i` (big-endian word) is slot `i`: enabled in that version, accepted by its member.
    pub enabled: [u8; 32],
    pub accepted: [u8; 32],
    pub kem: &'a [MemberKem<'a>],
    pub used_keys: &'a [[u8; 32]],
    pub reads: Reads,
}

impl GroupRead<'_> {
    /// The threshold and the direct members in force, enabled and accepted. `ReadNotAgreed` without a strict majority; `Argument` for
    /// a first structure that is not the UA's own.
    pub(crate) fn in_force(&self) -> Result<MsigStructure> {
        if !self.reads.strict_majority {
            return Err(Error::ReadNotAgreed);
        }
        if self.version == 0 && crate::derive_ua(MSIG, self.structure, false)? != self.ua {
            return Err(Error::Argument);
        }
        let mut s = MsigStructure::from_key_data(self.structure)?;
        let on = |i: u16| {
            (self.version == 0 || slot_enabled(&self.enabled, i)) && slot_enabled(&self.accepted, i)
        };
        let mut i = 0u16..;
        s.members.retain(|_| i.next().is_some_and(on));
        Ok(s)
    }

    /// `ua` as a container's recipient: a listed member (`NotListedMember`), with the KEM key its registry record authenticates
    /// (`MemberKemRecord`; a key the public check refuses `KemCheck`; a kind that holds none, an `msig` among them, `KemHolder`).
    pub(crate) fn recipient(&self, s: &MsigStructure, ua: &[u8; 32]) -> Result<Recipient> {
        listed(s, ua)?;
        let k = self.kem.iter().find(|k| k.ua == *ua);
        let k = k.ok_or(Error::MemberKemRecord)?;
        let kem_pk = stored_kem_key(ua, k.version, k.record)?.ok_or(Error::MemberKemRecord)?;
        let (KemRecord::Version { kind, key_data, .. }
        | KemRecord::Registration { kind, key_data, .. }) = k.record;
        Recipient::ua(*kind, key_data, k.version, &kem_pk)
    }
}

/// `ua` as a container's recipient among the cosigners of `g`: a listed member, or an accepted leaf of a listed member that is itself
/// an `msig`, by its own read in `inner` on the same registry. Each read is agreed and each KEM record checked.
pub(crate) fn cosigner(g: &GroupRead, inner: &[GroupRead], ua: &[u8; 32]) -> Result<Recipient> {
    let s = g.in_force()?;
    if listed(&s, ua).is_ok() {
        return g.recipient(&s, ua);
    }
    for i in inner {
        if i.registry == g.registry && listed(&s, &i.ua).is_ok() {
            let s = i.in_force()?;
            if listed(&s, ua).is_ok() {
                return i.recipient(&s, ua);
            }
        }
    }
    Err(Error::NotListedMember)
}

/// Whether the group's `operator` and the listed members that can check a debit (MOK-0010) reach the threshold: a member with a KEM
/// record that passes its check, or one that is itself an `msig` whose accepted leaves with one reach its own threshold, by its
/// agreed read in `inner`.
pub(crate) fn quorum(g: &GroupRead, inner: &[GroupRead], operator: &[u8; 32]) -> Result<bool> {
    fn reached(s: &MsigStructure, can: impl Fn(&[u8; 32]) -> bool) -> bool {
        let signs = s.members.iter().filter(|m| can(&m.id));
        signs.map(|m| u32::from(m.weight)).sum::<u32>() >= u32::from(s.threshold)
    }
    let s = g.in_force()?;
    Ok(reached(&s, |ua| {
        ua == operator
            || g.recipient(&s, ua).is_ok()
            || inner
                .iter()
                .filter(|i| i.registry == g.registry && i.ua == *ua)
                .any(|i| {
                    i.in_force().is_ok_and(|s| {
                        reached(&s, |leaf| leaf == operator || i.recipient(&s, leaf).is_ok())
                    })
                })
    }))
}

pub(crate) fn listed(s: &MsigStructure, ua: &[u8; 32]) -> Result<()> {
    let ok = s.members.iter().any(|m| m.id == *ua);
    ok.then_some(()).ok_or(Error::NotListedMember)
}

/// A backup as handed on: the unchanged format, and beside it the registry it was made for and its name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OpeningBackup {
    pub backup: PqzSeedBackup,
    pub registry: RegistryId,
    pub name: PqzBackupName,
    /// [`EACH_SHARE_IS_THE_KEY`] for `k` = 1: shown to the person.
    pub notice: Option<&'static str>,
}

/// What the operator's wallet tells its person of the backups of a group's held key (MOK-0012). None of them refuses anything.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BackupWarning {
    /// A listed member holds no share of the key's current backup: none was made, none was sealed to it, or it refused it.
    MemberWithoutShare { ua: [u8; 32] },
    /// Someone who is no longer a listed member was sealed a share of a backup of the key, and may still have it, whatever it answered:
    /// the remedy is a rotation to a new key version.
    FormerMemberWithShare { ua: [u8; 32] },
    /// The key came by a rebuild, a restore or a link: backups made elsewhere, and whom they were sealed to, are unknown here.
    OtherBackupsUnknown,
    /// Without the operator, the listed members that hold a share of the current backup are fewer than its `k`.
    TooFewShares { k: u8, holders: u8 },
    /// The operator is no longer a listed member: it still has the seed, and its proposals are refused.
    OperatorNotListed,
}

/// The person's word that a share past the eighth of one signer and group is kept.
#[derive(Clone, Copy, Debug)]
pub struct KeepManyShares;

/// The person's word that this UA is the one who rebuilds the key.
#[derive(Clone, Copy, Debug)]
pub struct ConfirmedRebuilder(pub [u8; 32]);

impl Wallet {
    /// The k-of-n backup of held opening key `pqz_key_hash` (MOK-0005 item 1), in its registration state or after: a share for each of
    /// `to`, direct members of the group `g` in force with a KEM record that passes its check, signed by `sender`, a listed member's
    /// key of this wallet. `k` is the person's choice; `None` takes the threshold in force where at most as many shares are made,
    /// else `Argument`: the person chooses. Its record is kept ([`Wallet::manifest`]'s `pqz_backups`) and no container.
    /// Refused with nothing sealed and nothing kept: `ReadNotAgreed`, `NotListedMember`, `MemberKemRecord`, `KemHolder`,
    /// `PqzBackupTime`, `PqzBackupRecordsFull`; `Argument` for another group or chain than the key's, a member twice, none or more
    /// than 16, `k` out of range, a listed key of the wallet that is not held (open its vault first).
    pub fn backup_pqz_opening_key(
        &self,
        pqz_key_hash: &[u8; 32],
        sender: &UaKey,
        g: &GroupRead,
        to: &[[u8; 32]],
        k: Option<u8>,
    ) -> Result<OpeningBackup> {
        self.backup_opening_with(pqz_key_hash, sender, g, to, k, now()?, os_coeffs)
    }

    /// Test-only: [`Wallet::backup_pqz_opening_key`] at `created` with the polynomial's coefficients given.
    #[cfg(feature = "vectors")]
    #[allow(clippy::too_many_arguments)]
    pub fn vectors_backup_pqz_opening_key(
        &self,
        pqz_key_hash: &[u8; 32],
        sender: &UaKey,
        g: &GroupRead,
        to: &[[u8; 32]],
        k: Option<u8>,
        created: u64,
        coeffs: &[[u8; 32]],
    ) -> Result<OpeningBackup> {
        self.backup_opening_with(pqz_key_hash, sender, g, to, k, created, |_| {
            Ok(Zeroizing::new(coeffs.to_vec()))
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn backup_opening_with(
        &self,
        pqz_key_hash: &[u8; 32],
        sender: &UaKey,
        g: &GroupRead,
        to: &[[u8; 32]],
        k: Option<u8>,
        created: u64,
        coeffs: impl FnOnce(u8) -> Result<Zeroizing<Vec<[u8; 32]>>>,
    ) -> Result<OpeningBackup> {
        let m = self.store.manifest();
        let held = |e: &&PqzHeldEntry| e.pqz_key_hash == *pqz_key_hash && e.opening.is_some();
        let e = m.pqz_held.iter().find(held).ok_or(Error::Argument)?;
        let chain = e.opening.map(|o| o.chain_uid);
        if e.ua != g.ua || chain != Some(g.registry.chain_uid) {
            return Err(Error::Argument);
        }
        let s = g.in_force()?;
        let signer = self.own_ua(sender)?;
        listed(&s, &signer)?;
        let twice = |(i, u): (usize, &[u8; 32])| to.iter().skip(i + 1).any(|v| v == u);
        let n = u8::try_from(to.len()).map_err(|_| Error::Argument)?;
        if !(1..=N_MAX).contains(&to.len()) || to.iter().enumerate().any(twice) {
            return Err(Error::Argument);
        }
        let k = k.or_else(|| u8::try_from(s.threshold).ok());
        let k = k.filter(|k| (1..=n).contains(k)).ok_or(Error::Argument)?;
        let recipients = to
            .iter()
            .map(|u| g.recipient(&s, u))
            .collect::<Result<Vec<_>>>()?;
        let name = PqzBackupName {
            pqz_key_hash: *pqz_key_hash,
            signer,
            created,
        };
        let header = ShareHeader {
            msig_ua: e.ua,
            version: e.version,
            pqz_key_hash: *pqz_key_hash,
            k,
            n,
        };
        // the record first, under one write with its tests: two backups of one second cannot both pass them
        self.store.with_all(|a, m| {
            let same = |r: &PqzBackupRecord| {
                (r.name.pqz_key_hash, r.name.created) == (*pqz_key_hash, created)
            };
            if m.pqz_backups.iter().any(same) {
                return Err(Error::PqzBackupTime);
            }
            m.pqz_backups.push(PqzBackupRecord {
                name,
                msig_ua: e.ua,
                version: e.version,
                k,
                recipients: to.to_vec(),
                refused: 0,
            });
            let fits = match BackupPayload::own_len(a, m) {
                Ok(l) if l <= HALF => Ok(()),
                Ok(_) => Err(Error::PqzBackupRecordsFull),
                Err(x) => Err(x),
            };
            if fits.is_err() {
                m.pqz_backups.pop();
            }
            fits
        })?;
        let sealed = crate::pqz3k::with_seed32(&self.store, e, |seed32| {
            deal(seed32, &coeffs(k)?, header, &recipients, sender, created)
        });
        let backup = sealed.inspect_err(|_| {
            let made = |r: &PqzBackupRecord| r.name != name;
            self.store.note(|m| m.pqz_backups.retain(made))
        })?;
        Ok(OpeningBackup {
            backup,
            registry: g.registry,
            name,
            notice: (k == 1).then_some(EACH_SHARE_IS_THE_KEY),
        })
    }

    /// The warnings about the backups of each opening key this wallet holds for the group of `g`, an agreed read of its structure in
    /// force (`ReadNotAgreed`: no warning is known, and nothing else stops), by key hash; `operator` is this wallet's own UA in
    /// it. `emptied`: the keys of versions that are not current and hold no balance and no credit, of which nothing is said. For
    /// the person: at unlock and before each proposal; no call refuses for want of a backup.
    pub fn pqz_backup_warnings(
        &self,
        g: &GroupRead,
        operator: &[u8; 32],
        emptied: &[[u8; 32]],
    ) -> Result<Vec<([u8; 32], BackupWarning)>> {
        let s = g.in_force()?;
        let is_listed = |u: &[u8; 32]| listed(&s, u).is_ok();
        let m = self.store.manifest();
        let mut out = vec![];
        for e in &m.pqz_held {
            let chain = e.opening.map(|o| o.chain_uid);
            let key = e.pqz_key_hash;
            if e.ua != g.ua || chain != Some(g.registry.chain_uid) || emptied.contains(&key) {
                continue;
            }
            let mut warn = |w| {
                if !out.contains(&(key, w)) {
                    out.push((key, w));
                }
            };
            let of_key = || m.pqz_backups.iter().filter(|r| r.name.pqz_key_hash == key);
            let current = of_key().max_by_key(|r| r.name.created);
            // whom the current backup's shares went to, but for those that said they hold none
            let holders: Vec<_> = current
                .iter()
                .flat_map(|r| {
                    r.recipients
                        .iter()
                        .zip(0..)
                        .map(|(u, i)| (u, r.refused >> i & 1))
                })
                .filter(|(_, refused)| *refused == 0)
                .map(|(u, _)| *u)
                .collect();
            for x in s.members.iter().filter(|x| !holders.contains(&x.id)) {
                warn(BackupWarning::MemberWithoutShare { ua: x.id });
            }
            for u in of_key().flat_map(|r| &r.recipients) {
                if !is_listed(u) {
                    warn(BackupWarning::FormerMemberWithShare { ua: *u });
                }
            }
            if !m.pqz_drawn.contains(&key) {
                warn(BackupWarning::OtherBackupsUnknown);
            }
            if let Some(r) = current {
                let others = holders.iter().filter(|u| *u != operator && is_listed(u));
                let n = others.count();
                if n < usize::from(r.k) {
                    warn(BackupWarning::TooFewShares {
                        k: r.k,
                        holders: u8::try_from(n).map_err(|_| Error::Argument)?,
                    });
                }
            }
            if !is_listed(operator) {
                warn(BackupWarning::OperatorNotListed);
            }
        }
        Ok(out)
    }

    /// Records that `member` answered backup `name` with `PQZ_SHARES_FULL`: it holds no share of it. `Argument` for a backup this
    /// wallet has no record of, or a UA it sealed none to.
    pub fn pqz_share_refused_by(&self, name: &PqzBackupName, member: &[u8; 32]) -> Result<()> {
        self.store.with_all(|_, m| {
            let r = m.pqz_backups.iter_mut().find(|r| r.name == *name);
            let r = r.ok_or(Error::Argument)?;
            let i = r.recipients.iter().position(|u| u == member);
            r.refused |= 1 << i.ok_or(Error::Argument)?;
            Ok(())
        })
    }

    /// Drops the records of every backup of key `pqz_key_hash`, by the person's choice, once its version is emptied. The recipients
    /// that left the group are named no more for it.
    pub fn drop_pqz_backup_records(&self, pqz_key_hash: &[u8; 32]) {
        self.store.note(|m| {
            m.pqz_backups
                .retain(|r| r.name.pqz_key_hash != *pqz_key_hash)
        });
    }

    /// Keeps the share in `c`, sealed to `kk`, of backup `name` that came with the registry of `g` (MOK-0005 item 3): only if `g`, the
    /// wallet's own read of the group the share's header names ([`KemKeyPair::pqz_share_header`]) on that registry, lists both
    /// the container's signer and `kk`'s UA. The share stays sealed. One already kept with that registry is kept once.
    /// `PqzSharesFull`: past half of a backup payload, or past the eighth of one signer and group without the person's word; the
    /// sender is then told. Else, with nothing kept and nothing to answer: `ReadNotAgreed`, `NotListedMember`, `Argument` (another
    /// group's or key's share, a KEM key of another wallet), and the container's own refusals.
    pub fn keep_pqz_share(
        &self,
        kk: &KemKeyPair,
        c: &SealedContainer,
        name: &PqzBackupName,
        g: &GroupRead,
        many: Option<KeepManyShares>,
    ) -> Result<()> {
        let own = self.own_kem_ua(kk)?;
        let h = open_share_from(kk, c, &c.sender_ua)?.h;
        if h.msig_ua != g.ua || h.pqz_key_hash != name.pqz_key_hash {
            return Err(Error::Argument);
        }
        let s = g.in_force()?;
        listed(&s, &c.sender_ua)?;
        listed(&s, &own)?;
        let share = KeptPqzShare {
            registry: g.registry,
            backup: *name,
            msig_ua: g.ua,
            container: c.clone(),
        };
        self.store.with_all(|_, m| {
            if m.pqz_shares.contains(&share) {
                return Ok(());
            }
            let same = |x: &&KeptPqzShare| {
                x.container.sender_ua == c.sender_ua && x.msig_ua == share.msig_ua
            };
            let asked = m.pqz_shares.iter().filter(same).count() >= SHARES_ASKED;
            // each with the list's comma, and the list's own name
            let size = |x: &KeptPqzShare| x.to_json().len() + 1;
            let all: usize = m.pqz_shares.iter().chain([&share]).map(size).sum();
            if (asked && many.is_none()) || all + 16 > HALF {
                return Err(Error::PqzSharesFull);
            }
            m.pqz_shares.push(share);
            Ok(())
        })
    }

    /// Drops the kept shares of backup `name`, by the person's choice.
    pub fn drop_pqz_shares(&self, name: &PqzBackupName) {
        self.store
            .note(|m| m.pqz_shares.retain(|x| x.backup != *name));
    }

    /// The kept share `c` of backup `name` that came with `g`'s registry, sealed again to `to`, signed by `sender`, the UA key it is
    /// sealed to (MOK-0005 item 3): the container, handed on with that registry and `name`. `to` must be a listed member of `g`
    /// whose KEM record passes its check, and the group must have used the share's key on that registry (`PqzKeyNotUsed`).
    /// `Argument` for a `c` not kept under that name and registry ([`Wallet::manifest`]'s `pqz_shares`). Opened under the
    /// signer it was accepted from, listed or not.
    pub fn reseal_pqz_share(
        &self,
        c: &SealedContainer,
        name: &PqzBackupName,
        g: &GroupRead,
        to: ConfirmedRebuilder,
        sender: &UaKey,
    ) -> Result<SealedContainer> {
        self.own_ua(sender)?;
        let s = g.in_force()?;
        let r = g.recipient(&s, &to.0)?;
        if !g.used_keys.contains(&name.pqz_key_hash) {
            return Err(Error::PqzKeyNotUsed);
        }
        self.kept_share(sender, c, name, &g.registry, &g.ua)?
            .seal_to(&r, sender)
    }

    /// The share in `c`, kept here under `name` and `registry` for the group `msig_ua`, opened with the KEM key of `key`'s UA at the
    /// version `c` names: a member's KEM key may have moved on between two shares of one backup.
    fn kept_share(
        &self,
        key: &UaKey,
        c: &SealedContainer,
        name: &PqzBackupName,
        registry: &RegistryId,
        msig_ua: &[u8; 32],
    ) -> Result<Share> {
        let m = self.store.manifest();
        let kept = m.pqz_shares.iter().any(|x| {
            (x.backup, x.registry, x.msig_ua) == (*name, *registry, *msig_ua) && x.container == *c
        });
        match c.recipient {
            RecipientId::Ua { ua, version } if kept && ua == self.own_ua(key)? => {
                open_share_from(&key.kem_key(version)?, c, &c.sender_ua)
            }
            _ => Err(Error::Argument),
        }
    }

    /// The key of the group's opening record `record` rebuilt from `shares`, containers this wallet kept of backup `name` with
    /// `registry` ([`Wallet::manifest`]'s `pqz_shares`), sealed to the UA of `key` at any of its KEM versions (MOK-0005 item 4):
    /// `record`, class and scope included, is an agreed read; the shares are of its group, version and key; the seed they give
    /// must have both of its keys. Then it is held, listed for that record, and its registration state is returned with
    /// [`REBUILT_KEY_ROTATE`] for the person. Else nothing is installed: `ReadNotAgreed`, `Argument` (fewer than `k` shares, one
    /// not kept so, shares of two backups, a key of another record, a seed this wallet lists for another use). Every share given
    /// is combined and one false share spoils the seed, which names nobody: call again without a container, by its `sender_ua`.
    pub fn rebuild_pqz_opening_key(
        &self,
        key: &UaKey,
        shares: &[SealedContainer],
        name: &PqzBackupName,
        registry: &RegistryId,
        record: &GroupRecord,
    ) -> Result<(HeldOpeningKey, &'static str)> {
        crate::facade::release_or_unlocked()?;
        record.agreed()?;
        let opening = record.opening_scope().ok_or(Error::Argument)?;
        if record.chain_uid != registry.chain_uid {
            return Err(Error::Argument);
        }
        let e = PqzHeldEntry {
            ua: record.ua,
            version: record.version,
            pqz_key_hash: record.pqz_key_hash,
            opening: Some(opening),
        };
        self.store.manifest().one_use(&e.pqz_key_hash, e.opening)?;
        let _lease = self.store.lease(); // the shares and the seed they give, through the install (T21 L82)
        let mut opened: Vec<Share> = vec![];
        for c in shares {
            let s = self.kept_share(key, c, name, registry, &e.ua)?;
            // one member's share handed on twice is one share
            if !opened.iter().any(|x| s.same(x)) {
                opened.push(s);
            }
        }
        let seed32 = combine_shares(&opened, &e.ua, e.version, &e.pqz_key_hash)?;
        crate::pqz3k::install_held(&self.store, &seed32, &e, Some(&record.open_kem_hash))?;
        self.store.note(|m| m.add_pqz_held(e));
        let key = crate::pqz3k::held(&self.store, &e.pqz_key_hash)?;
        Ok((key, REBUILT_KEY_ROTATE))
    }

    /// The UA of `key`, a derived UA key of this wallet.
    fn own_ua(&self, key: &UaKey) -> Result<[u8; 32]> {
        key.ua
            .filter(|_| key.secret.of_store(&self.store))
            .ok_or(Error::Argument)
    }
    /// The UA whose KEM key `kk` is, of this wallet.
    fn own_kem_ua(&self, kk: &KemKeyPair) -> Result<[u8; 32]> {
        match kk.recipient() {
            RecipientId::Ua { ua, .. } if kk.of_store(&self.store) => Ok(ua),
            _ => Err(Error::Argument),
        }
    }
}
