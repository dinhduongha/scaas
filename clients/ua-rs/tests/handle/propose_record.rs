// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! A group's key record and its rotation (`pqz3k/handle/propose_record.rs`, `Wallet::pqz_backup_warnings`; MOK-0012, MOK-0013): what
//! the operator proposes, what a cosigner signs with no secret of the group, what stops a new version until the person's word,
//! and what is only told. UNAUDITED.
use super::backup::{
    draw, group, member, read, record, structure, uas, word, Group, Member, CU, ON_T1, REG, SHARED,
    T1,
};
use super::debit::{blob, counters, digest, parsed, verifies};
use super::propose_debit::{admitted, all, authorized, due, group_keys, own as own_read, set};
use super::roll::{Counted, TOKEN};
use super::*;
use pqz_ffi::stmt::PQZL_ID;
use scaas_ua::facade::pqz::Mode;
use scaas_ua::pqz3k::{
    drop_stored_record, Action, DebitProposal, DebitTerms, GroupRecord, HeldOpeningKey,
    KeptProposal, RecordProposal, RecordRead, RecordShown, Registration, RotationRisk,
    PURPOSE_RECORD, RECORD_KEYS_ON_WORD,
};
use scaas_ua::ua_portable::{
    check_authorization_current, MemberSig, MsigMember, MsigStructure, MsigUpdate, ScopedKeyRecord,
};
use scaas_ua::wallet::{
    msig_combine, msig_slot_sig_current, msig_update_typed_data, seal_container, BackupWarning,
    ContainerExpect, ContainerSigner, ExpectedSender, GroupRead, MemberKem, Recipient,
    SealedContainer, Slot, PURPOSE_BACKUP,
};
use std::sync::atomic::{AtomicU32, Ordering};

const NOT_LISTED: Option<Refused> = Some(Refused::Wallet(Error::NotListedMember));

/// The token's scope as read: empty (`None`), or with `latest` its last version.
fn scope_at(latest: Option<u64>) -> RecordRead {
    RecordRead {
        token: T1,
        token_slot0: TOKEN,
        first_stored: latest.is_some(),
        latest: latest.unwrap_or(0),
        debit_fits: true,
        reads: READF,
    }
}
fn drawn(g: &Group, version: u64) -> (HeldOpeningKey, Registration) {
    let k = g.m[0].w.draw_pqz_opening_key(&g.ua, version, &ON_T1);
    let k = k.unwrap();
    let reg = k.prove_reg(&PQZL_ID).unwrap();
    (k, reg)
}
/// The operator's proposal of `k`'s record to members 1 and 2.
fn propose(
    a: &Group,
    k: &(HeldOpeningKey, Registration),
    r: &RecordRead,
    nobody_proves: bool,
    confirmed: &[RotationRisk],
    g: &GroupRead,
) -> Result<Vec<SealedContainer>, Refused> {
    let (to, by) = ([a.m[1].ua, a.m[2].ua], &a.m[0].key);
    k.0.propose_record(&k.1, 5000, r, nobody_proves, confirmed, g, &[], &to, by)
}
/// `m`'s signature of what it is shown, and how often its key was used.
fn sign(
    m: &Member,
    index: u16,
    p: &RecordProposal,
    shown: &RecordShown,
    confirmed: &[RotationRisk],
    first: &[u8],
    kept: &mut Vec<KeptProposal>,
) -> (Result<MemberSig, Refused>, u32) {
    let key = Counted(&m.key, AtomicU32::new(0));
    let slot = Slot::Member { index, key: &key };
    let sig = p.sign(kept, shown, confirmed, first, &|_| None, &[], None, &slot);
    (sig, key.1.load(Ordering::SeqCst))
}
/// The container `c` of the operator to member 1 with its payload changed by `f`.
fn changed(a: &Group, c: &SealedContainer, f: impl FnOnce(&mut Value)) -> SealedContainer {
    let me = &a.m[1];
    let x = ContainerExpect {
        purpose: PURPOSE_RECORD,
        sender: ExpectedSender::Ua(a.m[0].ua),
        recipient: me.kk.recipient(),
    };
    let pt = me.kk.open_container(c, &x, &|_| None, &|_| None, None);
    let mut v: Value = serde_json::from_slice(&pt.unwrap()).unwrap();
    f(&mut v);
    let to = Recipient::ua(0x0130, &me.key.key_data(), 0, &me.kk.kem_pk()).unwrap();
    let by = ContainerSigner::Key(&a.m[0].key);
    seal_container(&to, PURPOSE_RECORD, &by, 1, v.to_string().as_bytes(), None).unwrap()
}
fn hx(b: &[u8]) -> Value {
    format!("0x{}", hex::encode(b)).into()
}

/// MOK-0013 step 3: a cosigner with no share and no secret signs the record of a proof it verified itself, shown whose word the keys
/// are; two members' signatures are the group's on the record; every lie and every read that is not agreed is refused.
#[test]
fn record_signed_on_verified_proof() {
    let a = group(3);
    let k = drawn(&a, 0);
    let r = scope_at(None);
    read(&a, &[], |g| {
        let c = propose(&a, &k, &r, false, &[], &g).unwrap();
        let (pk, kem) = (k.0.pk(), k.0.open_kem_pk());
        let want = RecordShown {
            proposer: a.m[0].ua,
            token: T1,
            scope: T1,
            version: 0,
            pqz_key_hash: k.0.pqz_key_hash(),
            open_kem_hash: keccak256(&kem),
            pqz_pop_hash: keccak256(&k.1.proof),
            valid_until_block: 5000,
            risks: vec![],
            notice: RECORD_KEYS_ON_WORD,
        };
        let mut sigs = vec![];
        for (i, m) in a.m.iter().enumerate().skip(1) {
            let p = RecordProposal::open(&m.kk, &c[i - 1], &g, &[], &r).unwrap();
            assert_eq!(p.shown(), &want);
            let other = RecordShown {
                open_kem_hash: [1; 32],
                ..want.clone()
            };
            let mut kept = vec![];
            let (sig, uses) = sign(m, i as u16, &p, &other, &[], &a.first, &mut kept);
            assert_eq!((sig.err(), uses), (Some(Refused::NotShown), 0));
            assert!(kept.is_empty());
            let sig = sign(m, i as u16, &p, &want, &[], &a.first, &mut kept).0;
            sigs.push(sig.unwrap());
            assert_eq!(kept.len(), 1);
            let has = m.w.manifest();
            assert!(has.pqz_held.is_empty() && has.pqz_shares.is_empty());
        }
        let rec = ScopedKeyRecord {
            scope: T1,
            chain_uid: CU,
            version: 0,
            pqz_key: &pk,
            pqz_pop_hash: want.pqz_pop_hash,
            open_kem: &kem,
            valid_until_block: 5000,
        };
        let purpose = pqz3k::purpose_pqz_scoped_key();
        assert!(authorized(&a, &purpose, &digest(&a.ua, &rec), &sigs));
        assert!(!authorized(&a, &purpose, &[7; 32], &sigs));

        // the reads
        let open = |c: &SealedContainer, g: &GroupRead, r: &RecordRead| {
            RecordProposal::open(&a.m[1].kk, c, g, &[], r).err()
        };
        let one = GroupRead { reads: READ1, ..g };
        let unread = Some(Refused::Wallet(Error::ReadNotAgreed));
        assert_eq!(open(&c[0], &one, &r), unread);
        let gone = GroupRead {
            accepted: word(&[1, 2]),
            ..g
        };
        assert_eq!(open(&c[0], &gone, &r), NOT_LISTED);
        let bad = |f: &dyn Fn(&mut RecordRead), why: Refused| {
            let mut r = r;
            f(&mut r);
            assert_eq!(open(&c[0], &g, &r), Some(why));
            assert_eq!(propose(&a, &k, &r, false, &[], &g).err(), Some(why));
        };
        bad(&|r| r.reads = READ1, Refused::Unconfirmed);
        bad(&|r| r.token_slot0[6] = 0, Refused::NoOpening);
        // MOK-0015: the registry takes no `msig` record of the shared scope, so nobody proposes or signs one
        let shared = Refused::Input("a group's record of the shared scope");
        bad(&|r| r.token_slot0[7] = 0, shared);
        let h = a.m[0].w.draw_pqz_opening_key(&a.ua, 0, &SHARED).unwrap();
        let of_shared = (h.prove_reg(&PQZL_ID).unwrap(), h);
        let mut r2 = r;
        r2.token_slot0[7] = 0;
        let x = propose(&a, &(of_shared.1, of_shared.0), &r2, false, &[], &g);
        assert_eq!(x.err(), Some(shared));
        bad(&|r| r.first_stored = true, Refused::NotNextVersion);

        // the operator's words
        let next = drawn(&a, 1);
        let lie = |f: &dyn Fn(&mut Value), why: Refused| {
            let c = changed(&a, &c[0], f);
            assert_eq!(open(&c, &g, &r), Some(why));
        };
        let mut proof = k.1.proof.clone();
        let at = proof.len() / 2;
        proof[at] ^= 1;
        lie(&|v| v["proof"] = hx(&proof), Refused::Proposal);
        lie(&|v| v["proof"] = hx(&next.1.proof), Refused::Proposal);
        lie(&|v| v["pqzKey"] = hx(&next.0.pk()), Refused::Proposal);
        lie(&|v| v["openKem"] = hx(&[4; 32]), Refused::Proposal);
        lie(&|v| v["version"] = 1.into(), Refused::NotNextVersion);
        lie(&|v| v["pqzKeyHash"] = hx(&[1; 32]), Refused::Proposal);
        // another opening key is what nobody but the proposer can tell: it is shown as its word
        let kem = next.0.open_kem_pk();
        let c = changed(&a, &c[0], |v| v["openKem"] = hx(&kem));
        let p = RecordProposal::open(&a.m[1].kk, &c, &g, &[], &r).unwrap();
        assert_eq!(p.shown().open_kem_hash, keccak256(&kem));

        // the operator's own wallet proposes no proof of another key
        let mixed = (drawn(&a, 2).0, k.1.clone());
        let x = propose(&a, &mixed, &scope_at(Some(1)), false, &[], &g);
        assert_eq!(x.err(), Some(Refused::Proposal));
    });
}

/// MOK-0013: a rotation goes on from state: the next version by what is stored, one draw a version, and the proof kept by a member
/// outside its backup until an agreed read shows it stored; a version that cannot be used is left by the next one.
#[test]
fn rotation_resumes() {
    let a = group(3);
    let next = |r: RecordRead| r.next_version();
    assert_eq!(next(scope_at(None)), Ok(0));
    assert_eq!(next(scope_at(Some(0))), Ok(1));
    assert_eq!(next(scope_at(Some(4))), Ok(5));
    assert!(next(scope_at(Some(u64::MAX))).is_err());

    let k = drawn(&a, 0);
    let twice = a.m[0].w.draw_pqz_opening_key(&a.ua, 0, &ON_T1);
    assert_eq!(twice.err(), Some(Error::Argument), "one seed a version");
    read(&a, &[], |g| {
        let r = scope_at(None);
        let c = propose(&a, &k, &r, false, &[], &g).unwrap();
        let me = &a.m[1];
        let p = RecordProposal::open(&me.kk, &c[0], &g, &[], &r).unwrap();
        let mut kept = vec![];
        sign(me, 1, &p, p.shown(), &[], &a.first, &mut kept)
            .0
            .unwrap();
        let sent = kept[0].registration_proof(&me.kk).unwrap();
        assert_eq!(sent, k.1.proof, "any member sends it");
        assert_eq!(kept[0].debit_proof(&me.kk).err(), Some(ARG));
        assert!(me.w.manifest().to_json().len() < 10_000, "in no backup");
        let drop = |kept: &mut Vec<KeptProposal>, f: &dyn Fn(&mut GroupRecord)| {
            let mut r = record(&k.0);
            f(&mut r);
            drop_stored_record(kept, &REG, &r)
        };
        drop(&mut kept, &|r| r.proof_stored = false).unwrap();
        drop(&mut kept, &|r| r.version = 1).unwrap();
        drop(&mut kept, &|r| r.token = [0; 20]).unwrap();
        let one = drop(&mut kept, &|r| r.reads = READ1);
        assert_eq!((one, kept.len()), (Err(Refused::Unconfirmed), 1));
        drop(&mut kept, &|_| ()).unwrap();
        assert!(kept.is_empty());

        // version 1 registered, its proof lost everywhere: version 2 follows it
        let k2 = drawn(&a, 2);
        let c = propose(&a, &k2, &scope_at(Some(1)), false, &[], &g).unwrap();
        let p = RecordProposal::open(&me.kk, &c[0], &g, &[], &scope_at(Some(1)));
        assert_eq!(p.unwrap().shown().version, 2);
        let stale = propose(&a, &k2, &scope_at(Some(2)), false, &[], &g);
        assert_eq!(stale.err(), Some(Refused::NotNextVersion));
    });
}
const ARG: Refused = Refused::Wallet(Error::Argument);

/// MOK-0013 step 1: while the group could not move what its version holds, a later record is neither proposed nor signed without each
/// person's word; a first record only shows the same.
#[test]
fn rotation_refused_when_value_cannot_move() {
    use RotationRisk::{DebitDoesNotFit, NoQuorum, NobodyProves};
    let a = group(3);
    let (k0, k1) = (drawn(&a, 0), drawn(&a, 1));
    let me = &a.m[1];
    // the members' KEM records gone from the read, but for the recipients' of the container
    let kems = [&a.m[1], &a.m[2]].map(|m| MemberKem {
        ua: m.ua,
        version: 0,
        record: &m.record,
    });
    read(&a, &[], |g| {
        let fits = scope_at(Some(0));
        let long = RecordRead {
            debit_fits: false,
            ..fits
        };
        let no = |x: RotationRisk| Some(Refused::Rotation(x));
        let run = |r: &RecordRead, nobody, by: &[RotationRisk]| propose(&a, &k1, r, nobody, by, &g);
        assert_eq!(run(&long, false, &[]).err(), no(DebitDoesNotFit));
        assert_eq!(run(&long, false, &[NoQuorum]).err(), no(DebitDoesNotFit));
        assert_eq!(run(&fits, true, &[]).err(), no(NobodyProves));
        let both = run(&long, true, &[DebitDoesNotFit]);
        assert_eq!(both.err(), no(NobodyProves), "each on its own");
        run(&fits, true, &[NobodyProves]).unwrap();
        let c = run(&long, false, &[DebitDoesNotFit]).unwrap();

        // the cosigner's own test, on its own read
        let unread = GroupRead { kem: &[], ..g };
        for (g, r, risk) in [(g, long, DebitDoesNotFit), (unread, fits, NoQuorum)] {
            let p = RecordProposal::open(&me.kk, &c[0], &g, &[], &r).unwrap();
            assert_eq!(p.shown().risks, [risk]);
            let mut kept = vec![];
            let (sig, uses) = sign(me, 1, &p, p.shown(), &[], &a.first, &mut kept);
            assert_eq!((sig.err(), uses, kept.len()), (no(risk), 0, 0));
            let sig = sign(me, 1, &p, p.shown(), &[risk], &a.first, &mut kept);
            sig.0.unwrap();
        }

        // the quorum: the operator with one member that can check; none; a threshold neither reaches
        let quorum = |g: &GroupRead, inner: &[GroupRead], op| {
            let x = fits.risks(g, inner, &op).unwrap();
            assert!(x.is_empty() || x == [NoQuorum]);
            x.is_empty()
        };
        let op = a.m[0].ua;
        let with = |kem| GroupRead { kem, ..g };
        assert!(quorum(&with(&kems[..1]), &[], op));
        assert!(!quorum(&with(&[]), &[], op));
        assert!(quorum(&with(&kems), &[], a.out.ua), "the two members alone");
        assert!(!quorum(&with(&kems[..1]), &[], a.out.ua));
        let three = structure(&a.m.iter().collect::<Vec<_>>(), 3);
        let all_of = GroupRead {
            structure: &three,
            version: 1,
            enabled: word(&[0, 1, 2]),
            ..with(&kems[..1])
        };
        assert!(!quorum(&all_of, &[], op));

        // a member that is itself an `msig`: by its leaves' records, on its own agreed read
        let (x, y) = (member(), member());
        let mut leaves = [&x, &y];
        leaves.sort_by_key(|m| m.ua);
        let inner = structure(&leaves, 2);
        let inner_ua = scaas_ua::derive_ua(0x0120, &inner, false).unwrap();
        let mut members = [(0x0130, op), (0x0120, inner_ua)];
        members.sort_by_key(|m| m.1);
        let members = members.map(|(kind, id)| MsigMember {
            kind,
            id,
            weight: 1,
        });
        let first = MsigStructure {
            threshold: 2,
            members: members.into(),
        }
        .key_data();
        let kem = leaves.map(|m| MemberKem {
            ua: m.ua,
            version: 0,
            record: &m.record,
        });
        let outer = GroupRead {
            ua: scaas_ua::derive_ua(0x0120, &first, false).unwrap(),
            structure: &first,
            kem: &[],
            ..g
        };
        let gi = GroupRead {
            ua: inner_ua,
            structure: &inner,
            kem: &kem,
            ..g
        };
        assert!(quorum(&outer, &[gi], op));
        assert!(!quorum(&outer, &[], op), "not read");
        assert!(!quorum(&outer, &[GroupRead { reads: READ1, ..gi }], op));
        let one = GroupRead {
            kem: &kem[..1],
            ..gi
        };
        assert!(!quorum(&outer, &[one], op), "a leaf with no KEM record");
        let half = GroupRead {
            accepted: word(&[0]),
            ..gi
        };
        assert!(!quorum(&outer, &[half], op), "a leaf that did not accept");

        // a first record: told, not stopped
        let first = RecordRead {
            debit_fits: false,
            ..scope_at(None)
        };
        let c = propose(&a, &k0, &first, false, &[], &g).unwrap();
        let p = RecordProposal::open(&me.kk, &c[0], &g, &[], &first).unwrap();
        assert_eq!(p.shown().risks, [DebitDoesNotFit]);
        let sig = sign(me, 1, &p, p.shown(), &[], &a.first, &mut vec![]);
        sig.0.unwrap();
    });
}

/// MOK-0013 step 5: two good credits and a bad one under the old version, one landing after the new record: checked by the old handle,
/// the bad one marked, all migrated; under the new version is what they held less the fee.
#[test]
fn rotation_with_pending_credits() {
    let a = group(3);
    let h = admitted(draw(&a, &ON_T1));
    let make = |x, plant, salt| credit_to(&h, &a.ua, &CU, &T1, x, plant, salt);
    let early = [make(60, Plant::Honest, 1), make(9, Plant::Junk, 2)];
    let (next, _) = drawn(&a, 1);
    let late = make(40, Plant::Honest, 3);
    let (new, to) = (record(&next), group_keys(&a, &next));
    let c0 = accepted(h.check(&credit(T1, 0, &early[0])), 60);
    let bad = Credit {
        reads: READF,
        ..credit(T1, 1, &early[1])
    };
    let Ok(Checked::Skip(s)) = h.check(&bad) else {
        panic!("a bad credit")
    };
    assert_eq!(h.marks(&[s]).unwrap(), [1]);
    let c2 = accepted(h.check(&credit(T1, 2, &late)), 40);
    let win = [
        we(T1, 0, SLOT, Some(&early[0]), Some(&c0)),
        we(T1, 1, marked(SLOT), None, None),
        we(T1, 2, SLOT, Some(&late), Some(&c2)),
    ];
    let t = DebitTerms {
        beneficiary_ua: [0; 32],
        verifier_fee: 2,
        ..due(0, 0)
    };
    let d = deb(T1, 0, None, &win);
    let run = || {
        h.prove_migration(&d, &t, &to, None, 98, Mode::Hash, &new)
            .unwrap()
    };
    let (b, other) = (run(), run());
    assert!(verifies(&b) && verifies(&other));
    let (x, y) = (parsed(&b), parsed(&other));
    assert_ne!(x.u, y.u, "two migrations of one debit: the encryption");
    assert_ne!(x.u_f, y.u_f, "two migrations of one debit: the rest");
    assert_ne!(b.proof(), other.proof(), "two migrations of one debit");
    assert_eq!(b.p(), 3);
    let nh = next.admit(&new).unwrap();
    let code = blob(&b, &[1]);
    let acc = accepted(nh.check(&credit(T1, 3, &code)), 98);
    let win = [we(T1, 3, SLOT, Some(&code), Some(&acc))];
    assert_eq!(balance(nh.open_debit(&deb(T1, 0, None, &win))), Ok(98));
}

/// MOK-0013, `rotation_resumes`: version 1 is current and its seed is lost, the operator's wallet restored from a backup older than
/// its draw. Nothing moves to version 1, by the lost key's record or by a seed drawn again; version 0 keeps its balance; the group
/// registers version 2 and version 0 migrates to it.
#[test]
fn rotation_past_a_key_lost_with_its_wallet() {
    let a = group(3);
    let op = &a.m[0];
    let k0 = drawn(&a, 0).0;
    let to = Recipient::ua(0x0130, &a.out.key.key_data(), 0, &a.out.kk.kem_pk()).unwrap();
    let earlier = op.w.backup_seal(&op.key, &[to]).unwrap().remove(0);
    let k1 = drawn(&a, 1).0;
    let at = |k: &HeldOpeningKey, current| GroupRecord {
        current,
        latest: current,
        ..record(k)
    };
    let (r0, r1) = (at(&k0, 1), at(&k1, 1));
    let to1 = group_keys(&a, &k1);

    let x = ContainerExpect {
        purpose: PURPOSE_BACKUP,
        sender: ExpectedSender::Ua(op.ua),
        recipient: a.out.kk.recipient(),
    };
    let none = &|_| None;
    let w = Wallet::restore_backup(
        &a.out.kk,
        &earlier,
        &x,
        none,
        &|_| None,
        None,
        None,
        None,
        "",
    );
    let w = w.unwrap().unwrap();
    let key = w.ua_key(0x0130, 0, 0).unwrap();
    assert_eq!(key.ua(), Some(op.ua));
    let lost = w.pqz_opening_key(&r1.pqz_key_hash);
    assert_eq!(lost.err(), Some(Error::Argument));

    let h = w.pqz_opening_key(&r0.pqz_key_hash).unwrap();
    let h = h.admit(&r0).unwrap();
    let code = credit_to(&h, &a.ua, &CU, &T1, 100, Plant::Honest, 1);
    let acc = accepted(h.check(&credit(T1, 0, &code)), 100);
    let win = [we(T1, 0, SLOT, Some(&code), Some(&acc))];
    let d = deb(T1, 0, None, &win);
    let t = DebitTerms {
        beneficiary_ua: [0; 32],
        verifier_fee: 2,
        ..due(0, 0)
    };
    let to_lost = || h.prove_migration(&d, &t, &to1, None, 98, Mode::Hash, &r1);
    let before = counters(&h);
    assert_eq!(to_lost().err(), Some(ARG), "its key is not held");
    // a seed drawn again for version 1 is another key: no record of it, and not the registered one's
    let again = w.draw_pqz_opening_key(&a.ua, 1, &ON_T1).unwrap();
    assert_eq!(again.admit(&r1).err(), Some(Refused::NotThisHandle));
    assert_eq!(to_lost().err(), Some(ARG));
    assert_eq!(counters(&h), before, "no key used, nothing sealed");
    assert_eq!(balance(h.open_debit(&d)), Ok(100), "intact");

    let after = scope_at(Some(1));
    let propose = |version| {
        let k = match version {
            1 => w.pqz_opening_key(&w.manifest().pqz_held.last().unwrap().pqz_key_hash),
            v => w.draw_pqz_opening_key(&a.ua, v, &ON_T1),
        };
        let k = k.unwrap();
        let reg = k.prove_reg(&PQZL_ID).unwrap();
        let to = [a.m[1].ua, a.m[2].ua];
        let c = read(&a, &[], |g| {
            k.propose_record(&reg, 5000, &after, false, &[], &g, &[], &to, &key)
        });
        (k, c)
    };
    assert_eq!(propose(1).1.err(), Some(Refused::NotNextVersion));
    let (k2, c) = propose(after.next_version().unwrap());
    let c = c.unwrap();
    read(&a, &[], |g| {
        for (i, m) in a.m.iter().enumerate().skip(1) {
            let p = RecordProposal::open(&m.kk, &c[i - 1], &g, &[], &after).unwrap();
            assert_eq!((p.shown().version, &p.shown().risks[..]), (2, &[][..]));
            let sig = sign(m, i as u16, &p, p.shown(), &[], &a.first, &mut vec![]);
            sig.0.unwrap();
        }
    });
    let (r2, to2) = (record(&k2), group_keys(&a, &k2));
    let b = h
        .prove_migration(&d, &t, &to2, None, 98, Mode::Hash, &r2)
        .unwrap();
    assert!(verifies(&b));
    let h2 = k2.admit(&r2).unwrap();
    accepted(h2.check(&credit(T1, 1, &blob(&b, &[2]))), 98);
}

/// MOK-0012, the group's own call: a wallet that cosigned an opening record signs a member disabled, one appended and another
/// threshold with no key, share or backup of the group in it, and none used; after the change the operator's debit is
/// cosigned by the members then in force.
#[test]
fn group_change_asks_nothing_of_keys() {
    let a = set();
    let g0 = &a.g;
    let list = [&g0.m[0], &g0.m[1], &g0.m[2], &g0.out];
    // appended after the three: slots keep their index
    let mut s = MsigStructure::from_key_data(&g0.first).unwrap();
    s.members.push(MsigMember {
        kind: 0x0130,
        id: g0.out.ua,
        weight: 1,
    });
    let uses = a.h.secret_loads();
    for threshold in [3, 2] {
        s.threshold = threshold;
        let u = MsigUpdate {
            ua: g0.ua,
            chain_uid: CU,
            registry: REG.registry,
            version: 1,
            structure: s.clone(),
            enabled: word(&[0, 1, 3]),
            valid_until_block: 5000,
        };
        let td = msig_update_typed_data(&u).unwrap();
        let purpose = scaas_ua::purpose_tag("msig-update").unwrap();
        let d = td.digest().unwrap();
        let sigs = [1u16, 2].map(|index| {
            let key = &g0.m[usize::from(index)].key;
            let slot = Slot::Member { index, key };
            let none = |_: [u8; 32], _: Option<u64>| None;
            msig_slot_sig_current(
                &g0.first,
                &none,
                &|_| None,
                &purpose,
                &d,
                None,
                Some(&td),
                &slot,
            )
            .unwrap()
        });
        assert!(authorized(g0, &purpose, &d, &sigs));
    }
    for m in &g0.m[1..] {
        let has = m.w.manifest();
        assert!(has.pqz_held.is_empty() && has.pqz_shares.is_empty());
        assert!(has.pqz_backups.is_empty());
    }
    assert_eq!(a.h.secret_loads(), uses);

    // in force: the operator, member 1 and the appended one, 2 of 3
    let later = s.key_data();
    let code = credit_to(&a.h, &g0.ua, &CU, &T1, 100, Plant::Honest, 1);
    let acc = accepted(a.h.check(&credit(T1, 0, &code)), 100);
    let win = [we(T1, 0, SLOT, Some(&code), Some(&acc))];
    let (t, d) = (due(0, 0), deb(T1, 0, None, &win));
    let b = a.h.prove_refresh(&d, &t).unwrap();
    read(g0, &[], |g| {
        let g = GroupRead {
            structure: &later,
            version: 1,
            enabled: word(&[0, 1, 3]),
            ..g
        };
        let shown = all(&b, 1, 0, t, Action::Refresh);
        let send = |to: &[[u8; 32]]| {
            a.h.propose_debit(&b, &shown, None, &g, &[], to, &g0.m[0].key)
        };
        assert_eq!(send(&[g0.m[2].ua]).err(), NOT_LISTED, "disabled");
        let c = send(&[list[1].ua, list[3].ua]).unwrap();
        let pk = a.h.pk();
        let r = own_read(&pk, &win, None, None);
        let sigs = [(1u16, &c[0]), (3, &c[1])].map(|(index, c)| {
            let m = list[usize::from(index)];
            let p = DebitProposal::open(&m.kk, c, &g, &r).unwrap();
            let slot = Slot::Member { index, key: &m.key };
            let shown = p.shown().clone();
            let first = &g0.first;
            p.sign(&mut vec![], &shown, first, &|_| None, &[], None, &slot)
                .unwrap()
        });
        let at = |id: [u8; 32], _: Option<u64>| {
            (id == g0.ua).then(|| (later.clone(), word(&[0, 1, 3]), 1))
        };
        let sig = msig_combine(&g0.first, &at, &sigs).unwrap();
        let m = scaas_ua::facade::pqz::pqz_auth_message(b.op(), b.stmt(), b.proof(), b.auditor())
            .unwrap();
        let td = scaas_ua::wallet::scaas_typed_data("PqzAuth", None, &T1, 22779, &CU, &m).unwrap();
        let keys = |id: [u8; 32]| {
            let m = list.iter().find(|m| m.ua == id)?;
            Some((0x0130u16, m.key.key_data()))
        };
        check_authorization_current(
            &g0.first,
            &g0.ua,
            &scaas_ua::purpose_tag("zether-auth").unwrap(),
            &td.digest().unwrap(),
            &sig.signature,
            &sig.members,
            &scaas_ua::Domain {
                generation: 1,
                chain_id: 1,
                registry: [0; 20],
                chain_uid: CU,
            },
            &keys,
            &at,
            Some(&|_, _| true),
        )
        .unwrap();
    });
}

/// The backups' warnings (MOK-0012), on backups made at a given second.
#[cfg(feature = "vectors")]
mod warnings {
    use super::super::roll::{call, own as roll_read};
    use super::*;
    use scaas_ua::pqz3k::{RollEntry, RollOver, RollProposal, RollRead, RollShown};
    use scaas_ua::wallet::{OpeningBackup, UaKey};
    use BackupWarning as W;

    fn back(
        g: &Group,
        k: &HeldOpeningKey,
        r: &GroupRead,
        to: &[[u8; 32]],
        threshold: Option<u8>,
        created: u64,
    ) -> OpeningBackup {
        let (op, h) = (&g.m[0], k.pqz_key_hash());
        let k = usize::from(threshold.unwrap_or(2));
        let co = vec![[9; 32]; k - 1];
        op.w.vectors_backup_pqz_opening_key(&h, &op.key, r, to, threshold, created, &co)
            .unwrap()
    }
    fn told(w: &Wallet, g: &GroupRead, op: &[u8; 32], emptied: &[[u8; 32]]) -> Vec<W> {
        let all = w.pqz_backup_warnings(g, op, emptied).unwrap();
        all.into_iter().map(|(_, w)| w).collect()
    }
    fn without(ua: [u8; 32]) -> W {
        W::MemberWithoutShare { ua }
    }
    fn former(ua: [u8; 32]) -> W {
        W::FormerMemberWithShare { ua }
    }

    /// Each warning, alone where it can be; none for a backup whose recipients are the listed members and whose `k` the others reach.
    #[test]
    fn backup_warnings() {
        let a = group(3);
        let k = draw(&a, &ON_T1);
        let (op, hash) = (a.m[0].ua, k.pqz_key_hash());
        let w = &a.m[0].w;
        let mut s = MsigStructure::from_key_data(&a.first).unwrap();
        s.members.push(MsigMember {
            kind: 0x0120,
            id: [0xee; 32],
            weight: 1,
        });
        let nested = s.key_data();
        read(&a, &[], |g| {
            let at = |structure, enabled: &[u8]| GroupRead {
                structure,
                version: 1,
                enabled: word(enabled),
                ..g
            };
            let one = GroupRead { reads: READ1, ..g };
            let x = w.pqz_backup_warnings(&one, &op, &[]);
            assert_eq!(x.err(), Some(Error::ReadNotAgreed));
            w.pqz_opening_key(&hash).expect("no warning, still held");

            let every: Vec<_> = uas(&a).into_iter().map(without).collect();
            assert_eq!(told(w, &g, &op, &[]), every, "no backup made");
            let b = back(&a, &k, &g, &uas(&a), None, 100);
            assert_eq!(told(w, &g, &op, &[]), []);

            // a listed `msig` holds no KEM key; a member that left; the operator that left
            let x = told(w, &at(&nested, &[0, 1, 2, 3]), &op, &[]);
            assert_eq!(x, [without([0xee; 32])]);
            let short = |holders| W::TooFewShares { k: 2, holders };
            let left = at(&a.first, &[0, 1]);
            assert_eq!(told(w, &left, &op, &[]), [former(a.m[2].ua), short(1)]);
            let out = told(w, &at(&a.first, &[1, 2]), &op, &[]);
            assert_eq!(out, [former(op), W::OperatorNotListed]);
            assert_eq!(told(w, &left, &op, &[hash]), [], "emptied");

            // a refusal: no share, not counted, named once it left
            w.pqz_share_refused_by(&b.name, &a.m[2].ua).unwrap();
            assert_eq!(told(w, &g, &op, &[]), [without(a.m[2].ua), short(1)]);
            assert_eq!(told(w, &left, &op, &[]), [former(a.m[2].ua), short(1)]);

            // a version drawn and not registered yet
            let k1 = w.draw_pqz_opening_key(&a.ua, 1, &ON_T1).unwrap();
            back(&a, &k1, &g, &uas(&a), None, 100);
            let x = w.pqz_backup_warnings(&left, &op, &[hash]).unwrap();
            let h1 = k1.pqz_key_hash();
            assert_eq!(x, [(h1, former(a.m[2].ua)), (h1, short(1))]);

            // n of n with the default `k`
            let three = structure(&a.m.iter().collect::<Vec<_>>(), 3);
            let strict = at(&three, &[0, 1, 2]);
            let b = back(&a, &k1, &strict, &uas(&a), Some(3), 101);
            assert_eq!(b.backup.header.k, 3);
            let want = W::TooFewShares { k: 3, holders: 2 };
            assert_eq!(told(w, &strict, &op, &[hash]), [want]);
        });
        // another group's read says nothing of these keys
        let other = group(2);
        read(&other, &[], |g| assert_eq!(told(w, &g, &op, &[]), []));
    }

    /// A rebuilt key: whom its earlier backups went to is unknown here until its version is emptied.
    #[test]
    fn a_rebuilt_key_is_told_of_unknown_backups() {
        let a = group(3);
        let k = draw(&a, &ON_T1);
        let used = [k.pqz_key_hash()];
        let new = &a.m[1];
        read(&a, &used, |g| {
            let b = back(&a, &k, &g, &uas(&a), Some(1), 100);
            let share = &b.backup.shares[1];
            new.w
                .keep_pqz_share(&new.kk, share, &b.name, &g, None)
                .unwrap();
            new.w
                .rebuild_pqz_opening_key(
                    &new.key,
                    &b.backup.shares[1..2],
                    &b.name,
                    &REG,
                    &record(&k),
                )
                .unwrap();
            let x = told(&new.w, &g, &new.ua, &[]);
            assert!(x.contains(&W::OtherBackupsUnknown));
            assert_eq!(told(&new.w, &g, &new.ua, &used), []);
            let own = told(&a.m[0].w, &g, &a.m[0].ua, &[]);
            assert!(!own.contains(&W::OtherBackupsUnknown), "drawn here");
        });
    }

    /// A new backup to the members in force clears the first and the fourth; who left still has a share of the earlier one.
    #[test]
    fn new_backup_clears_warning() {
        let a = group(3);
        let k = draw(&a, &ON_T1);
        let (op, w) = (a.m[0].ua, &a.m[0].w);
        let mut s = MsigStructure::from_key_data(&a.first).unwrap();
        s.members.push(MsigMember {
            kind: 0x0130,
            id: a.out.ua,
            weight: 1,
        });
        let later = s.key_data();
        read(&a, &[], |g| {
            back(&a, &k, &g, &uas(&a), None, 100);
            let g = GroupRead {
                structure: &later,
                version: 1,
                enabled: word(&[0, 1, 3]),
                ..g
            };
            let short = W::TooFewShares { k: 2, holders: 1 };
            let gone = former(a.m[2].ua);
            assert_eq!(told(w, &g, &op, &[]), [without(a.out.ua), gone, short]);
            let to = [op, a.m[1].ua, a.out.ua];
            back(&a, &k, &g, &to, None, 101);
            assert_eq!(told(w, &g, &op, &[]), [gone]);
            assert_eq!(told(w, &g, &op, &[k.pqz_key_hash()]), []);
        });
    }

    /// No warning about a backup stops a record; an operator that left is refused as any other stranger to the list.
    #[test]
    fn warning_never_refuses() {
        let a = group(3);
        let (k0, k1) = (drawn(&a, 0), drawn(&a, 1));
        let (op, w) = (a.m[0].ua, &a.m[0].w);
        read(&a, &[], |g| {
            assert_eq!(told(w, &g, &op, &[]).len(), 6, "no backup of either key");
            propose(&a, &k0, &scope_at(None), false, &[], &g).unwrap();
            let next = scope_at(Some(0));
            propose(&a, &k1, &next, false, &[], &g).unwrap();
            for k in [&k0.0, &k1.0] {
                back(&a, k, &g, &uas(&a), None, 100);
            }
            let r = GroupRead {
                version: 1,
                enabled: word(&[0, 1]),
                ..g
            };
            assert_eq!(told(w, &r, &op, &[]).len(), 4);
            let send = |g: &GroupRead, to: &[[u8; 32]]| {
                let by = &a.m[0].key;
                k1.0.propose_record(&k1.1, 5000, &next, false, &[], g, &[], to, by)
            };
            send(&r, &[a.m[1].ua]).unwrap();
            let r = GroupRead {
                enabled: word(&[1, 2]),
                ..r
            };
            assert!(told(w, &r, &op, &[]).contains(&W::OperatorNotListed));
            assert_eq!(send(&r, &[a.m[1].ua]).err(), NOT_LISTED);
        });
    }

    /// A rollover of the one credit of `h` and a debit after it, each proposed by `by` to member `i` of `a` and signed by it.
    fn roll_and_debit(
        h: &PqzKeyHandle,
        by: &UaKey,
        g: &GroupRead,
        a: &Group,
        i: u16,
    ) -> [Result<(), Refused>; 2] {
        let m = &a.m[usize::from(i)];
        let slot = Slot::Member {
            index: i,
            key: &m.key,
        };
        let code = credit_to(h, &a.ua, &CU, &T1, 100, Plant::Honest, 1);
        let c = Credit {
            reads: READF,
            ..credit(T1, 0, &code)
        };
        let good = h.check_entry(&c, None).unwrap();
        let entry = |outcome| RollEntry {
            index: 0,
            slot: SLOT,
            code: Some(&code[..]),
            outcome,
        };
        let (mine, theirs) = ([entry(Some(&good))], [entry(None)]);
        let r = RollOver {
            n: 1,
            marks: &[],
            ..call(&mine)
        };
        let shown = RollShown {
            n: 1,
            mark_count: 0,
            marks: &[],
        };
        let roll = h.propose_roll_over(&r, &shown, g, &[], &[m.ua], by);
        let roll = roll.map(|c| {
            let r: RollRead = roll_read(&theirs);
            let p = RollProposal::open(&m.kk, &c[0], g, &r).unwrap();
            p.sign(p.shown(), &a.first, &|_| None, &[], None, &slot)
                .unwrap();
        });

        let acc = accepted(Ok(good), 100);
        let win = [we(T1, 0, SLOT, Some(&code), Some(&acc))];
        let t = due(0, 0);
        let b = h.prove_refresh(&deb(T1, 0, None, &win), &t).unwrap();
        let shown = all(&b, 1, 0, t, Action::Refresh);
        let debit = h.propose_debit(&b, &shown, None, g, &[], &[m.ua], by);
        let debit = debit.map(|c| {
            let pk = h.pk();
            let r = own_read(&pk, &win, None, None);
            let p = DebitProposal::open(&m.kk, &c[0], g, &r).unwrap();
            let kept = &mut vec![];
            p.sign(kept, p.shown(), &a.first, &|_| None, &[], None, &slot)
                .unwrap();
        });
        [roll, debit]
    }

    /// A rollover and a debit under each warning alone: proposed and signed; under the fifth the operator's are refused by the list,
    /// and those of the listed member that rebuilt the key are proposed and signed.
    #[test]
    fn rollover_and_debit_under_each_warning() {
        let a = group(3);
        let k = draw(&a, &ON_T1);
        let (hash, rec) = (k.pqz_key_hash(), record(&k));
        let (op, new) = (&a.m[0], &a.m[1]);
        let h = k.admit(&rec).unwrap();
        let held = || op.w.pqz_opening_key(&hash).unwrap();
        read(&a, &[hash], |g| {
            let every: Vec<_> = uas(&a).into_iter().map(without).collect();
            assert_eq!(told(&op.w, &g, &op.ua, &[]), every);
            assert_eq!(roll_and_debit(&h, &op.key, &g, &a, 1), [Ok(()), Ok(())]);

            back(&a, &held(), &g, &uas(&a), Some(3), 100);
            let short = W::TooFewShares { k: 3, holders: 2 };
            assert_eq!(told(&op.w, &g, &op.ua, &[]), [short]);
            assert_eq!(roll_and_debit(&h, &op.key, &g, &a, 1), [Ok(()), Ok(())]);

            let b = back(&a, &held(), &g, &uas(&a), Some(1), 101);
            assert_eq!(told(&op.w, &g, &op.ua, &[]), [], "control");
            let left = GroupRead {
                version: 1,
                enabled: word(&[0, 1]),
                ..g
            };
            assert_eq!(told(&op.w, &left, &op.ua, &[]), [former(a.m[2].ua)]);
            assert_eq!(roll_and_debit(&h, &op.key, &left, &a, 1), [Ok(()), Ok(())]);

            // the rebuilder, with a backup of its own
            new.w
                .keep_pqz_share(&new.kk, &b.backup.shares[1], &b.name, &g, None)
                .unwrap();
            let (k, _) = new
                .w
                .rebuild_pqz_opening_key(&new.key, &b.backup.shares[1..2], &b.name, &REG, &rec)
                .unwrap();
            let h1 = k.admit(&rec).unwrap();
            new.w
                .backup_pqz_opening_key(&hash, &new.key, &g, &uas(&a), Some(1))
                .unwrap();
            let unknown = W::OtherBackupsUnknown;
            assert_eq!(told(&new.w, &g, &new.ua, &[]), [unknown]);
            assert_eq!(roll_and_debit(&h1, &new.key, &g, &a, 2), [Ok(()), Ok(())]);

            let gone = GroupRead {
                enabled: word(&[1, 2]),
                ..left
            };
            assert!(told(&op.w, &gone, &op.ua, &[]).contains(&W::OperatorNotListed));
            let refused = roll_and_debit(&h, &op.key, &gone, &a, 1);
            assert_eq!(refused.map(|r| r.err()), [NOT_LISTED, NOT_LISTED]);
            assert_eq!(
                roll_and_debit(&h1, &new.key, &gone, &a, 2),
                [Ok(()), Ok(())]
            );
        });
    }
}
