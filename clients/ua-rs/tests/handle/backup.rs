// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The backup of a group's held opening key around the unchanged share format (`wallet::pqz_group`; MOK-0005, MOK-0004): the members in
//! force, the record of a backup, a share kept with its registry, its reseal, the rebuild. UNAUDITED.
use super::*;
use scaas_ua::facade::pqz_backup::PqzSeedBackup;
use scaas_ua::pqz3k::{GroupRecord, HeldOpeningKey};
use scaas_ua::ua_portable::{MsigMember, MsigStructure, RegisterArgs};
use scaas_ua::wallet::{
    ConfirmedRebuilder, ContainerExpect, ExpectedSender, GroupRead, KeepManyShares, KemKeyPair,
    KemRecord, KeptPqzShare, Manifest, MemberKem, OpeningBackup, PqzBackupName, PqzBackupRecord,
    PqzHeldOpening, Recipient, RegistrationOptions, RegistryId, SealedContainer, UaKey, Vault,
    EACH_SHARE_IS_THE_KEY, PURPOSE_BACKUP, REBUILT_KEY_ROTATE,
};

pub(super) const CU: [u8; 32] = [0xC5; 32];
pub(super) const T1: [u8; 20] = [0xa1; 20];
pub(super) const SHARED: PqzHeldOpening = PqzHeldOpening {
    chain_uid: CU,
    token: None,
};
pub(super) const ON_T1: PqzHeldOpening = PqzHeldOpening {
    chain_uid: CU,
    token: Some(T1),
};
pub(super) const REG: RegistryId = RegistryId {
    chain_uid: CU,
    registry: [0x51; 20],
};
const REG2: RegistryId = RegistryId {
    chain_uid: CU,
    registry: [0x52; 20],
};

pub(super) struct Member {
    pub(super) w: Wallet,
    pub(super) key: UaKey,
    pub(super) kk: KemKeyPair,
    pub(super) ua: [u8; 32],
    pub(super) record: KemRecord,
}
pub(super) fn member() -> Member {
    let w = Wallet::generate().unwrap().0;
    let key = w.ua_key(0x0130, 0, 0).unwrap();
    let o = RegistrationOptions {
        kem: true,
        families: Some(vec![]),
        ..Default::default()
    };
    let RegisterArgs::Register {
        kind,
        key_data,
        attrs,
        pop,
        ..
    } = key.registration_args(&o).unwrap().args
    else {
        panic!("register")
    };
    let kk = key.kem_key(0).unwrap();
    Member {
        ua: key.ua().unwrap(),
        record: KemRecord::Registration {
            kind,
            key_data,
            attrs,
            pop,
            kem_pk: kk.kem_pk(),
        },
        w,
        key,
        kk,
    }
}

/// An `msig` 2-of-n and one more UA outside it. Members in id order: `m[0]` is the operator.
pub(super) struct Group {
    pub(super) m: Vec<Member>,
    pub(super) out: Member,
    pub(super) first: Vec<u8>,
    pub(super) ua: [u8; 32],
}
pub(super) fn structure(m: &[&Member], threshold: u16) -> Vec<u8> {
    let mut ids: Vec<_> = m.iter().map(|m| m.ua).collect();
    ids.sort_unstable();
    let members = ids.iter().map(|id| MsigMember {
        kind: 0x0130,
        id: *id,
        weight: 1,
    });
    let members = members.collect();
    MsigStructure { threshold, members }.key_data()
}
pub(super) fn group(n: usize) -> Group {
    unlock();
    let mut m: Vec<_> = (0..n).map(|_| member()).collect();
    m.sort_by_key(|m| m.ua);
    let first = structure(&m.iter().collect::<Vec<_>>(), 2);
    Group {
        ua: scaas_ua::derive_ua(0x0120, &first, false).unwrap(),
        out: member(),
        first,
        m,
    }
}
pub(super) fn word(slots: &[u8]) -> [u8; 32] {
    let mut w = [0; 32];
    for s in slots {
        w[31 - usize::from(s / 8)] |= 1 << (s % 8);
    }
    w
}
/// `f` over the read of `g` on [`REG`]: its first structure, every member accepted, their KEM records, `used` as its used keys.
pub(super) fn read<R>(g: &Group, used: &[[u8; 32]], f: impl FnOnce(GroupRead) -> R) -> R {
    let kem = |m: &'_ Member| (m.ua, m.record.clone());
    let recs: Vec<_> = g.m.iter().chain([&g.out]).map(kem).collect();
    let kem: Vec<_> = recs
        .iter()
        .map(|(ua, record)| MemberKem {
            ua: *ua,
            version: 0,
            record,
        })
        .collect();
    f(GroupRead {
        registry: REG,
        ua: g.ua,
        structure: &g.first,
        version: 0,
        enabled: word(&[]),
        accepted: word(&[0, 1, 2, 3]),
        kem: &kem,
        used_keys: used,
        reads: READF,
    })
}
pub(super) fn uas(g: &Group) -> Vec<[u8; 32]> {
    g.m.iter().map(|m| m.ua).collect()
}
pub(super) fn draw(g: &Group, o: &PqzHeldOpening) -> HeldOpeningKey {
    g.m[0].w.draw_pqz_opening_key(&g.ua, 0, o).unwrap()
}
fn deal(g: &Group, k: &HeldOpeningKey, r: &GroupRead) -> Result<OpeningBackup, Error> {
    let op = &g.m[0];
    op.w.backup_pqz_opening_key(&k.pqz_key_hash(), &op.key, r, &uas(g), None)
}
pub(super) fn record(k: &HeldOpeningKey) -> GroupRecord {
    GroupRecord {
        ua: k.ua(),
        kind: 0x0120,
        key_class: if k.scope() == [0; 20] { 2 } else { 3 },
        chain_uid: CU,
        token: k.scope(),
        opening: true,
        version: k.version(),
        pqz_key_hash: k.pqz_key_hash(),
        open_kem_hash: keccak256(&k.open_kem_pk()),
        proof_stored: true,
        current: k.version(),
        latest: k.version(),
        reads: READF,
    }
}
fn keep(m: &Member, c: &SealedContainer, n: &PqzBackupName, r: &GroupRead) -> Result<(), Error> {
    m.w.keep_pqz_share(&m.kk, c, n, r, None)
}
/// The containers `m` keeps under `n`, in the order they came.
fn kept(m: &Member, n: &PqzBackupName) -> Vec<SealedContainer> {
    let all = m.w.manifest().pqz_shares;
    let of = all.into_iter().filter(|x| x.backup == *n);
    of.map(|x| x.container).collect()
}
/// `m` seals the last share it keeps under `n` again.
fn reseal(
    m: &Member,
    n: &PqzBackupName,
    r: &GroupRead,
    to: &Member,
) -> Result<SealedContainer, Error> {
    let to = ConfirmedRebuilder(to.ua);
    m.w.reseal_pqz_share(kept(m, n).last().unwrap(), n, r, to, &m.key)
}
/// The manifest `m` opened from its vault, as an app does after a restart.
#[cfg(feature = "vectors")]
fn set_manifest(w: &Wallet, m: &Manifest) {
    let json = m.to_json();
    let v = Vault::vectors_seal(&w.vault_id().unwrap(), "manifest", json.as_bytes(), PASS).unwrap();
    w.open_label_vault(&v, Unlock::VaultPassphrase(PASS))
        .unwrap();
}
fn shares(m: &Member) -> usize {
    m.w.manifest().pqz_shares.len()
}

/// Item 1: shares go to members in force with a checked KEM record, on a strict majority's word; the format is the built one.
#[test]
fn backup_for_members_in_force() {
    let g = group(3);
    let k = draw(&g, &ON_T1);
    let (op, hash) = (&g.m[0], k.pqz_key_hash());
    let b = read(&g, &[], |r| deal(&g, &k, &r)).unwrap();
    let h = b.backup.header;
    assert_eq!(
        (h.msig_ua, h.version, h.pqz_key_hash, h.k, h.n),
        (g.ua, 0, hash, 2, 3)
    );
    assert_eq!((b.registry, b.notice), (REG, None));
    let j = b.backup.to_json();
    assert_eq!(
        PqzSeedBackup::from_json(j.as_bytes()).unwrap(),
        b.backup,
        "v 1"
    );
    let kept = op.w.manifest().pqz_backups;
    assert_eq!(
        (kept.len(), kept[0].name, &kept[0].recipients),
        (1, b.name, &uas(&g))
    );

    let refused = |to: &[[u8; 32]], k: Option<u8>, f: &dyn Fn(&mut GroupRead), why: Error| {
        read(&g, &[], |mut r| {
            f(&mut r);
            let x = op.w.backup_pqz_opening_key(&hash, &op.key, &r, to, k);
            assert_eq!(x.err(), Some(why));
        });
        assert_eq!(op.w.manifest().pqz_backups.len(), 1, "nothing kept");
    };
    let all = uas(&g);
    refused(&all, None, &|r| r.reads = READ1, Error::ReadNotAgreed);
    refused(&[all[0], g.out.ua], None, &|_| (), Error::NotListedMember);
    refused(
        &all,
        None,
        &|r| r.accepted = word(&[0, 1]),
        Error::NotListedMember,
    );
    refused(
        &all,
        None,
        &|r| r.accepted = word(&[1, 2]),
        Error::NotListedMember,
    );
    let disabled = |r: &mut GroupRead| (r.version, r.enabled) = (1, word(&[0, 1]));
    refused(&all, None, &disabled, Error::NotListedMember);
    refused(&all, None, &|r| r.kem = &[], Error::MemberKemRecord);
    refused(&all, None, &|r| r.ua[0] ^= 1, Error::Argument);
    refused(
        &all,
        None,
        &|r| r.registry.chain_uid[0] ^= 1,
        Error::Argument,
    );
    let twice = [all[0], all[1], all[0]];
    for (to, k) in [
        (&all[..], Some(0)),
        (&all, Some(4)),
        (&all[..1], None),
        (&twice, None),
        (&[], None),
    ] {
        refused(to, k, &|_| (), Error::Argument);
    }
    // a member whose KEM record is another holder's
    let other = [MemberKem {
        ua: all[1],
        version: 0,
        record: &g.out.record,
    }];
    read(&g, &[], |r| {
        let r = GroupRead { kem: &other, ..r };
        let x =
            op.w.backup_pqz_opening_key(&hash, &op.key, &r, &all[1..2], Some(1));
        assert_eq!(x.err(), Some(Error::MemberKemRecord));
    });
    // a member's record over a key the public check refuses (bit 255 of pk_X, CTR-UA-0079): that check's name
    let mut high = g.m[1].record.clone();
    let KemRecord::Registration { attrs, kem_pk, .. } = &mut high else {
        panic!("version 0 is the registration's")
    };
    attrs.kem.x25519[31] |= 0x80;
    kem_pk[1600] |= 0x80;
    let high = [MemberKem {
        ua: all[1],
        version: 0,
        record: &high,
    }];
    read(&g, &[], |r| {
        let r = GroupRead { kem: &high, ..r };
        let x =
            op.w.backup_pqz_opening_key(&hash, &op.key, &r, &all[1..2], Some(1));
        assert_eq!(x.err(), Some(Error::KemCheck));
    });
    // a first structure that is not the UA's own
    let two = structure(&[&g.m[0], &g.m[1]], 2);
    read(&g, &[], |r| {
        let r = GroupRead {
            structure: &two,
            ..r
        };
        assert_eq!(deal(&g, &k, &r).err(), Some(Error::Argument));
    });
    // a member appended later receives a share; k = 1 is told
    let later = structure(&[&g.m[0], &g.m[1], &g.m[2], &g.out], 2);
    let one = read(&g, &[], |r| {
        let r = GroupRead {
            structure: &later,
            version: 1,
            enabled: word(&[0, 1, 2, 3]),
            ..r
        };
        std::thread::sleep(std::time::Duration::from_secs(1)); // another second, another name
        op.w.backup_pqz_opening_key(&hash, &op.key, &r, &[g.out.ua], Some(1))
    });
    assert_eq!(one.unwrap().notice, Some(EACH_SHARE_IS_THE_KEY));
}

/// Item 2: a name per backup of a key; the records stay within the wallet's half of a payload; a refusal by a recipient is noted.
#[cfg(feature = "vectors")]
#[test]
fn backup_records_are_named_and_bounded() {
    let g = group(3);
    let (k, other) = (draw(&g, &ON_T1), draw(&g, &SHARED));
    let op = &g.m[0];
    let at = |k: &HeldOpeningKey, created: u64| {
        read(&g, &[], |r| {
            let (h, to) = (k.pqz_key_hash(), uas(&g));
            op.w.vectors_backup_pqz_opening_key(&h, &op.key, &r, &to, None, created, &[[9; 32]])
        })
    };
    let b = at(&k, 100).unwrap();
    assert_eq!(at(&k, 100).err(), Some(Error::PqzBackupTime));
    at(&other, 100).expect("another key's, the same second");
    at(&k, 101).unwrap();

    op.w.pqz_share_refused_by(&b.name, &g.m[2].ua).unwrap();
    assert_eq!(op.w.manifest().pqz_backups[0].refused, 0b100);
    let stranger = op.w.pqz_share_refused_by(&b.name, &g.out.ua);
    assert_eq!(stranger, Err(Error::Argument));
    // the manifest and the backup payload carry the records
    let m = op.w.manifest();
    assert_eq!(Manifest::from_json(m.to_json().as_bytes()).unwrap(), m);

    let mut full = op.w.manifest();
    let filler = |i: u64| PqzBackupRecord {
        name: PqzBackupName {
            created: 1000 + i,
            ..b.name
        },
        msig_ua: g.ua,
        version: 0,
        k: 2,
        recipients: vec![[7; 32]; 16],
        refused: 0,
    };
    let size = {
        let mut one = Manifest::default();
        let none = one.to_json().len();
        one.pqz_backups = vec![filler(0), filler(1)];
        let two = one.to_json().len();
        one.pqz_backups.pop();
        assert!(none < one.to_json().len());
        two - one.to_json().len()
    };
    // all but the last few hundred bytes of the half, then until the bound is met
    full.pqz_backups
        .extend((0..((512 << 10) / size - 3) as u64).map(filler));
    set_manifest(&op.w, &full);
    let mut last = None;
    for created in 200..240 {
        let n = op.w.manifest().pqz_backups.len();
        match at(&k, created) {
            Ok(_) => assert_eq!(op.w.manifest().pqz_backups.len(), n + 1),
            Err(e) => {
                assert_eq!(op.w.manifest().pqz_backups.len(), n, "nothing kept");
                last = Some((e, created));
                break;
            }
        }
    }
    let (e, created) = last.expect("the bound");
    assert_eq!(e, Error::PqzBackupRecordsFull);
    assert!(created > 200, "the last that fits is made");
    let to = Recipient::ua(0x0130, &g.out.key.key_data(), 0, &g.out.kk.kem_pk()).unwrap();
    op.w.backup_seal(&op.key, &[to]).expect("still seals");
    op.w.drop_pqz_backup_records(&k.pqz_key_hash());
    assert_eq!(op.w.manifest().pqz_backups.len(), 1, "the other key's");
    at(&k, 300).unwrap();
}

/// Item 3: kept only from a signer the wallet's own read lists beside itself; two bounds, each refused by name.
#[cfg(feature = "vectors")]
#[test]
fn share_accepted_from_listed_signer() {
    let g = group(3);
    let k = draw(&g, &ON_T1);
    let me = &g.m[1];
    read(&g, &[], |r| {
        let b = deal(&g, &k, &r).unwrap();
        let c = &b.backup.shares[1];
        assert_eq!(me.kk.pqz_share_header(c).unwrap(), b.backup.header);
        let refused = |r: GroupRead, why: Error| {
            assert_eq!(keep(me, c, &b.name, &r).err(), Some(why));
            assert_eq!(shares(me), 0, "nothing kept");
        };
        refused(
            GroupRead {
                accepted: word(&[1, 2]),
                ..r
            },
            Error::NotListedMember,
        ); // not the signer
        refused(
            GroupRead {
                accepted: word(&[0, 2]),
                ..r
            },
            Error::NotListedMember,
        ); // not this wallet
        refused(GroupRead { reads: READ1, ..r }, Error::ReadNotAgreed);
        let mut n = b.name;
        n.pqz_key_hash[0] ^= 1;
        assert_eq!(keep(me, c, &n, &r).err(), Some(Error::Argument));
        assert!(
            keep(&g.m[2], c, &b.name, &r).is_err(),
            "another member's share"
        );
        assert_eq!(shares(me) + shares(&g.m[2]), 0);
        keep(me, c, &b.name, &r).unwrap();
        keep(me, c, &b.name, &r).unwrap();
        assert_eq!(shares(me), 1, "one share, kept once");
        let m = me.w.manifest();
        assert_eq!(Manifest::from_json(m.to_json().as_bytes()).unwrap(), m);

        // seven more of the signer: the ninth asks
        let at = |created: u64| {
            let op = &g.m[0];
            let to = uas(&g);
            op.w.vectors_backup_pqz_opening_key(
                &k.pqz_key_hash(),
                &op.key,
                &r,
                &to,
                None,
                created,
                &[[9; 32]],
            )
            .unwrap()
        };
        for created in 1..8 {
            let b = at(created);
            keep(me, &b.backup.shares[1], &b.name, &r).unwrap();
        }
        let ninth = at(8);
        let c9 = &ninth.backup.shares[1];
        assert_eq!(
            keep(me, c9, &ninth.name, &r).err(),
            Some(Error::PqzSharesFull)
        );
        assert_eq!(shares(me), 8);
        // another signer's is not asked for: `g.m[2]` hands its share of the first backup on
        keep(&g.m[2], &b.backup.shares[2], &b.name, &r).unwrap();
        let used = [k.pqz_key_hash()];
        let on = reseal(
            &g.m[2],
            &b.name,
            &GroupRead {
                used_keys: &used,
                ..r
            },
            me,
        )
        .unwrap();
        keep(me, &on, &b.name, &r).unwrap();
        me.w.keep_pqz_share(&me.kk, c9, &ninth.name, &r, Some(KeepManyShares))
            .unwrap();
        assert_eq!(shares(me), 10);

        // past half of a payload: refused though confirmed, the earlier kept, the wallet still seals its backup
        let mut m = me.w.manifest();
        let one = m.pqz_shares[0].clone();
        let len = {
            let a = m.to_json().len();
            m.pqz_shares.push(one.clone());
            m.to_json().len() - a
        };
        m.pqz_shares.pop();
        let filler = |i: u64| KeptPqzShare {
            backup: PqzBackupName {
                created: 5000 + i,
                ..one.backup
            },
            ..one.clone()
        };
        m.pqz_shares
            .extend((0..((512 << 10) / len - 10) as u64).map(filler));
        set_manifest(&me.w, &m);
        let n = shares(me);
        let tenth = at(9);
        let x = me.w.keep_pqz_share(
            &me.kk,
            &tenth.backup.shares[1],
            &tenth.name,
            &r,
            Some(KeepManyShares),
        );
        assert_eq!((x.err(), shares(me)), (Some(Error::PqzSharesFull), n));
        let to = Recipient::ua(0x0130, &g.out.key.key_data(), 0, &g.out.kk.kem_pk()).unwrap();
        me.w.backup_seal(&me.key, &[to]).expect("still seals");
        me.w.drop_pqz_shares(&one.backup);
        assert_eq!(shares(me), n - 2, "both of that name, no other");
    });
}

/// Item 3: a share is read, sealed again and used under the registry it came with, never one a caller names later.
#[test]
fn share_read_on_its_registry() {
    let g = group(3);
    let k = draw(&g, &ON_T1);
    let used = [k.pqz_key_hash()];
    let (me, to) = (&g.m[1], &g.m[2]);
    read(&g, &used, |r| {
        let b = deal(&g, &k, &r).unwrap();
        keep(me, &b.backup.shares[1], &b.name, &r).unwrap();
        let second = GroupRead {
            registry: REG2,
            ..r
        };
        assert_eq!(
            reseal(me, &b.name, &second, to).err(),
            Some(Error::Argument)
        );
        let x =
            me.w.rebuild_pqz_opening_key(&me.key, &kept(me, &b.name), &b.name, &REG2, &record(&k));
        assert_eq!(x.err(), Some(Error::Argument));
        // delivered again with a registry where the group never used the key: kept, never sealed on
        keep(me, &b.backup.shares[1], &b.name, &second).unwrap();
        let unused = GroupRead {
            used_keys: &[],
            ..second
        };
        assert_eq!(
            reseal(me, &b.name, &unused, to).err(),
            Some(Error::PqzKeyNotUsed)
        );
        reseal(me, &b.name, &r, to).expect("control");
    });
}

/// Item 3: only a listed member with a checked KEM record gets a share again, by the holder's own key, on an agreed read; a share
/// from one the group disabled is not kept.
#[test]
fn reseal_refuses_unauthenticated_rebuilder() {
    let g = group(3);
    let k = draw(&g, &ON_T1);
    let used = [k.pqz_key_hash()];
    let (me, to) = (&g.m[1], &g.m[2]);
    read(&g, &used, |r| {
        let b = deal(&g, &k, &r).unwrap();
        // its own share, a true one, that it has not kept: nothing says which registry it came with
        let (c, on) = (&b.backup.shares[1], ConfirmedRebuilder(to.ua));
        let early = me.w.reseal_pqz_share(c, &b.name, &r, on, &me.key);
        assert_eq!(early.err(), Some(Error::Argument), "not kept here");
        keep(me, c, &b.name, &r).unwrap();
        let refused = |r: GroupRead, to: &Member, why: Error| {
            assert_eq!(reseal(me, &b.name, &r, to).err(), Some(why));
        };
        refused(r, &g.out, Error::NotListedMember);
        refused(
            GroupRead {
                accepted: word(&[0, 1]),
                ..r
            },
            to,
            Error::NotListedMember,
        );
        refused(GroupRead { reads: READ1, ..r }, to, Error::ReadNotAgreed);
        let other = [MemberKem {
            ua: to.ua,
            version: 0,
            record: &g.out.record,
        }];
        refused(GroupRead { kem: &other, ..r }, to, Error::MemberKemRecord);
        let by = |c: &SealedContainer, by: &UaKey| {
            let to = ConfirmedRebuilder(to.ua);
            me.w.reseal_pqz_share(c, &b.name, &r, to, by).err()
        };
        let mine = &b.backup.shares[1];
        assert_eq!(by(mine, &me.key), None, "control");
        assert_eq!(by(mine, &to.key), Some(Error::Argument), "another's key");
        let other = &b.backup.shares[2];
        assert_eq!(by(other, &me.key), Some(Error::Argument), "another's share");

        let on = reseal(me, &b.name, &r, to).unwrap();
        assert_eq!(on.sender_ua, me.ua, "signed by its reseller");
        let gone = GroupRead {
            accepted: word(&[0, 2]),
            ..r
        };
        assert_eq!(
            keep(to, &on, &b.name, &gone).err(),
            Some(Error::NotListedMember)
        );
        keep(to, &on, &b.name, &r).unwrap();
    });
}

/// Item 4: the shares of one backup, by its name, rebuild the key for the record an agreed read shows and nothing else; the operator
/// may be gone; the new operator checks a pending credit and proves a debit.
#[cfg(feature = "vectors")]
#[test]
fn rebuild_restores_the_key_of_its_record() {
    let g = group(3);
    for o in [SHARED, ON_T1] {
        let k = draw(&g, &o);
        let used = [k.pqz_key_hash()];
        let new = &g.m[1];
        read(&g, &used, |r| {
            let to = uas(&g);
            let at = |created: u64, c: u8| {
                let op = &g.m[0];
                op.w.vectors_backup_pqz_opening_key(
                    &used[0],
                    &op.key,
                    &r,
                    &to,
                    None,
                    created,
                    &[[c; 32]],
                )
                .unwrap()
            };
            let (b, b2) = (at(100, 9), at(101, 8));
            keep(new, &b.backup.shares[1], &b.name, &r).unwrap();
            let good = record(&k);
            let rebuild = |shares: &[SealedContainer], r: &GroupRecord| {
                new.w
                    .rebuild_pqz_opening_key(&new.key, shares, &b.name, &REG, r)
            };
            let own = b.backup.shares[1].clone();
            let no = Some(Error::Argument);
            let one = rebuild(core::slice::from_ref(&own), &good);
            assert_eq!(one.err(), no, "one of two");
            // a share of the second backup handed on as the first's: no key
            keep(&g.m[2], &b2.backup.shares[2], &b2.name, &r).unwrap();
            let mixed = reseal(&g.m[2], &b2.name, &r, new).unwrap();
            keep(new, &mixed, &b.name, &r).unwrap();
            let two = rebuild(&kept(new, &b.name), &good);
            assert_eq!(two.err(), no, "two polynomials");

            // the operator left the group; its containers still open. Member 2 keeps a false share under the name as well: it
            // hands on the one it chooses
            keep(&g.m[2], &b2.backup.shares[2], &b.name, &r).unwrap();
            keep(&g.m[2], &b.backup.shares[2], &b.name, &r).unwrap();
            let left = GroupRead {
                version: 1,
                enabled: word(&[1, 2]),
                ..r
            };
            let on = reseal(&g.m[2], &b.name, &left, new).unwrap();
            keep(new, &on, &b.name, &left).unwrap();
            // enough good shares and a false one: no key by all of them, and nobody is named; the good ones chosen give it below
            assert_eq!(kept(new, &b.name).len(), 3);
            assert_eq!(rebuild(&kept(new, &b.name), &good).err(), no);
            let good_ones = [own, on];
            let foreign = [good_ones[0].clone(), b.backup.shares[2].clone()];
            assert_eq!(rebuild(&foreign, &good).err(), no, "another's container");
            // the same true share sealed to it once more, not kept
            let unkept = reseal(&g.m[2], &b.name, &left, new).unwrap();
            let unkept = [good_ones[0].clone(), unkept];
            assert_eq!(rebuild(&unkept, &good).err(), no, "not kept here");

            let refused = |f: &dyn Fn(&mut GroupRecord), why: Error| {
                let mut r = good;
                f(&mut r);
                assert_eq!(rebuild(&good_ones, &r).err(), Some(why));
                assert!(new
                    .w
                    .manifest()
                    .pqz_held
                    .iter()
                    .all(|e| e.pqz_key_hash != used[0]));
                assert!(
                    new.w.pqz_opening_key(&used[0]).is_err(),
                    "nothing installed"
                );
            };
            refused(&|r| r.open_kem_hash[0] ^= 1, Error::Argument);
            refused(&|r| r.pqz_key_hash[0] ^= 1, Error::Argument);
            refused(&|r| r.reads = READ1, Error::ReadNotAgreed);
            refused(&|r| r.key_class = 1, Error::Argument);
            refused(&|r| r.kind = 0x0130, Error::Argument);
            refused(&|r| r.version = 1, Error::Argument);
            refused(&|r| r.ua[0] ^= 1, Error::Argument);
            refused(&|r| r.chain_uid[0] ^= 1, Error::Argument);

            let (again, notice) = rebuild(&good_ones, &good).unwrap();
            assert_eq!(notice, REBUILT_KEY_ROTATE);
            assert_eq!((again.pk(), again.open_kem_pk()), (k.pk(), k.open_kem_pk()));
            assert_eq!(new.w.manifest().pqz_held.last().unwrap().opening, Some(o));
            assert_eq!(new.w.pqz_held_key(&used[0]).err(), Some(Error::Argument));
            let h = again.admit(&good).unwrap();
            let code = credit_to(&h, &g.ua, &CU, &T1, 0x1234, Plant::Honest, 1);
            let acc = accepted(h.check(&credit(T1, 0, &code)), 0x1234);
            let win = [we(T1, 0, SLOT, Some(&code), Some(&acc))];
            let t = super::debit::terms(0, 0);
            let b = h.prove_refresh(&deb(T1, 0, None, &win), &t).unwrap();
            assert!(super::debit::verifies(&b));
        });
    }
    // MOK-0004: a member that only kept and sealed on a share holds no key of the group
    let m = g.m[2].w.manifest();
    assert!(m.pqz_held.is_empty() && m.pqz_backups.is_empty());
}

/// Item 4: a member whose KEM key moved on between the backup and a reseal keeps shares to two versions of it, and rebuilds from
/// both.
#[test]
fn rebuild_across_a_kem_rotation() {
    let g = group(3);
    let k = draw(&g, &ON_T1);
    let used = [k.pqz_key_hash()];
    let (new, m2) = (&g.m[1], &g.m[2]);
    read(&g, &used, |r| {
        let b = deal(&g, &k, &r).unwrap();
        keep(new, &b.backup.shares[1], &b.name, &r).unwrap();
        keep(m2, &b.backup.shares[2], &b.name, &r).unwrap();
        let kk1 = new.key.kem_key(1).unwrap();
        let purpose = scaas_ua::purpose_tag("kem").unwrap();
        let digest = scaas_ua::ua_portable::kem_record_digest(&new.ua, 1, &kk1.kem_pk());
        let sig = scaas_ua::wallet::ua_sig(&new.key, None, &purpose, &digest.unwrap());
        let record1 = KemRecord::Version {
            kind: 0x0130,
            key_data: new.key.key_data(),
            kem_pk: kk1.kem_pk(),
            sig: sig.unwrap().signature,
        };
        let kem = [
            MemberKem {
                ua: new.ua,
                version: 1,
                record: &record1,
            },
            MemberKem {
                ua: m2.ua,
                version: 0,
                record: &m2.record,
            },
        ];
        let later = GroupRead { kem: &kem, ..r };
        let on = reseal(m2, &b.name, &later, new).unwrap();
        assert_eq!(on.recipient, kk1.recipient());
        new.w
            .keep_pqz_share(&kk1, &on, &b.name, &later, None)
            .unwrap();
        let both = kept(new, &b.name);
        let again = new
            .w
            .rebuild_pqz_opening_key(&new.key, &both, &b.name, &REG, &record(&k));
        assert_eq!(again.unwrap().0.pqz_key_hash(), used[0]);
        // the rebuilder hands on either
        for c in &both {
            let to = ConfirmedRebuilder(m2.ua);
            new.w
                .reseal_pqz_share(c, &b.name, &later, to, &new.key)
                .unwrap();
        }
    });
}

/// Item 4: the entry of the registry's own key installs nothing for an opening record, marked in the wallet or not.
#[test]
fn built_rebuild_refuses_opening_record() {
    let g = group(3);
    let k = draw(&g, &ON_T1);
    let used = [k.pqz_key_hash()];
    let from = [g.m[0].ua];
    read(&g, &used, |r| {
        let op = &g.m[0];
        let b =
            op.w.backup_pqz_opening_key(&used[0], &op.key, &r, &uas(&g), Some(1))
                .unwrap();
        let new = &g.m[1];
        let x = ContainerExpect {
            purpose: scaas_ua::facade::pqz_backup::PURPOSE_PQZ_SHARE,
            sender: ExpectedSender::Set(&from),
            recipient: new.kk.recipient(),
        };
        let one = &b.backup.shares[1..2];
        let built = |r: &GroupRecord| {
            let none = &|_| None;
            new.w
                .reconstruct_pqz_seed(&new.kk, one, &x, none, &|_| None, None, r)
        };
        let good = record(&k);
        assert_eq!(built(&good).err(), Some(Error::Argument));
        let own = GroupRecord {
            key_class: 1,
            token: [0; 20],
            ..good
        };
        let read1 = GroupRecord {
            reads: READ1,
            ..own
        };
        assert_eq!(built(&read1).err(), Some(Error::ReadNotAgreed));
        assert!(new.w.manifest().pqz_held.is_empty());
        // listed for its opening record: not the registry's
        keep(new, &one[0], &b.name, &r).unwrap();
        new.w
            .rebuild_pqz_opening_key(&new.key, one, &b.name, &REG, &good)
            .unwrap();
        assert_eq!(built(&own).err(), Some(Error::Argument));
        assert_eq!(new.w.pqz_held_key(&used[0]).err(), Some(Error::Argument));
    });
}

/// Items 2 and 3: the wallet's own backup carries its backup records and the shares it keeps; the wallet restored from it has them.
#[test]
fn records_and_shares_survive_a_restore() {
    let g = group(3);
    let k = draw(&g, &ON_T1);
    let op = &g.m[0];
    read(&g, &[], |r| {
        let b = deal(&g, &k, &r).unwrap();
        keep(op, &b.backup.shares[0], &b.name, &r).unwrap();
    });
    let to = Recipient::ua(0x0130, &g.out.key.key_data(), 0, &g.out.kk.kem_pk()).unwrap();
    let c = op.w.backup_seal(&op.key, &[to]).unwrap().remove(0);
    let x = ContainerExpect {
        purpose: PURPOSE_BACKUP,
        sender: ExpectedSender::Ua(op.ua),
        recipient: g.out.kk.recipient(),
    };
    let none = &|_| None;
    let w = Wallet::restore_backup(&g.out.kk, &c, &x, none, &|_| None, None, None, None, "");
    let (old, new) = (op.w.manifest(), w.unwrap().unwrap().manifest());
    assert_eq!((old.pqz_backups.len(), old.pqz_shares.len()), (1, 1));
    assert_eq!(
        (new.pqz_backups, new.pqz_shares),
        (old.pqz_backups, old.pqz_shares)
    );
    // MOK-0012: the copy does not know what backups the first wallet makes after it
    assert_eq!(old.pqz_drawn, [k.pqz_key_hash()]);
    assert!(new.pqz_drawn.is_empty());
}

/// MOK-0004: the held key's public entries are these, none of which gives a secret, and its seed is copied out for one caller, the
/// deal of its shares. (That the type has no other method is its compile-fail rows.)
#[test]
fn group_secret_leaves_only_as_shares() {
    let src = |f: &str| {
        let p = format!("{}/src/{f}", env!("CARGO_MANIFEST_DIR"));
        std::fs::read_to_string(p).unwrap()
    };
    let held = src("pqz3k/handle/held.rs");
    let public = |l: &str| {
        Some(
            l.trim_start()
                .strip_prefix("pub fn ")?
                .split('(')
                .next()?
                .to_owned(),
        )
    };
    let entries: Vec<_> = held.lines().filter_map(public).collect();
    let want = [
        "ua",
        "class",
        "scope",
        "version",
        "pk",
        "pqz_key_hash",
        "open_kem_pk",
        "prove_reg",
        "admit",
    ];
    assert_eq!(entries, want);
    let calls = |f: &str| src(f).matches("with_seed32(").count();
    assert_eq!(
        (calls("wallet/pqz_group.rs"), calls("wallet/mod.rs")),
        (1, 0)
    );
    assert_eq!(
        (calls("wallet/manifest.rs"), calls("pqz3k/handle.rs")),
        (0, 0)
    );
}
