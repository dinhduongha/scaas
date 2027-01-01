// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! A group's credits, its rollover and the marks (`PqzKeyHandle::check_entry`, `pqz3k/handle/propose.rs`; MOK-0006, MOK-0007): the
//! auditor of an entry, the operator's proposal from its own outcomes, a cosigner's checks. UNAUDITED.
use super::backup::{draw, group, read, record, structure, word, Group, Member, CU, ON_T1, T1};
use super::*;
use scaas_ua::pqz3k::{
    RollAsked, RollEntry, RollOver, RollProposal, RollProposalShown, RollRead, RollShown,
    MARKS_ARE_PERMANENT, NOT_CHECKED, OUTCOMES_NOT_CHECKED_HERE, PURPOSE_ROLL_OVER,
};
use scaas_ua::ua_portable::MemberSig;
use scaas_ua::wallet::{
    msig_combine, scaas_typed_data, seal_container, ContainerSigner, GroupRead, Recipient,
    SealedContainer, SignRequest, Signer, Slot, StoreId, UaKey,
};
use std::sync::atomic::{AtomicU32, Ordering};

pub(super) const TOKEN: [u8; 32] = {
    let mut w = [0u8; 32];
    (w[9], w[7], w[6]) = (1, 1, 1); // OFFCHAIN, its own key, the opening
    w
};

/// The operator's handle and its account: 0 good, 1 TRIVIAL, 2 a bad credit.
struct Account {
    g: Group,
    h: PqzKeyHandle,
    codes: [Vec<u8>; 2],
}
fn account() -> Account {
    let g = group(3);
    let k = draw(&g, &ON_T1);
    let r = record(&k);
    let h = k.admit(&r).unwrap();
    let codes = [(Plant::Honest, 1), (Plant::Junk, 2)]
        .map(|(p, salt)| credit_to(&h, &g.ua, &CU, &T1, 9, p, salt));
    Account { g, h, codes }
}
impl Account {
    fn entries<'a>(&'a self, outcomes: [Option<&'a Checked>; 2]) -> [RollEntry<'a>; 3] {
        let e = |index, slot, code, outcome| RollEntry {
            index,
            slot,
            code,
            outcome,
        };
        [
            e(0, SLOT, Some(&self.codes[0][..]), outcomes[0]),
            e(1, TRIVIAL, None, None),
            e(2, SLOT, Some(&self.codes[1][..]), outcomes[1]),
        ]
    }
    fn outcome(&self, index: u64, code: usize, reads: Reads) -> Checked {
        let c = Credit {
            reads,
            ..credit(T1, index, &self.codes[code])
        };
        self.h.check_entry(&c, None).unwrap()
    }
    fn propose(
        &self,
        r: &RollOver,
        g: &GroupRead,
        by: &UaKey,
    ) -> Result<Vec<SealedContainer>, Refused> {
        let shown = RollShown {
            n: r.n,
            mark_count: r.marks.len() as u64,
            marks: r.marks,
        };
        let to = [self.g.m[1].ua, self.g.m[2].ua];
        self.h.propose_roll_over(r, &shown, g, &[], &to, by)
    }
    /// The control's proposal: all three rolled, 2 marked.
    fn control(&self, g: &GroupRead) -> Vec<SealedContainer> {
        let (good, skip) = (self.outcome(0, 0, READF), self.outcome(2, 1, READF));
        let entries = self.entries([Some(&good), Some(&skip)]);
        self.propose(&call(&entries), g, &self.g.m[0].key).unwrap()
    }
}
pub(super) fn call<'a>(entries: &'a [RollEntry<'a>]) -> RollOver<'a> {
    RollOver {
        token: T1,
        token_slot0: TOKEN,
        chain_id: 22779,
        roll_seq: 3,
        rolled: 0,
        n: 3,
        marks: &[2],
        entries,
        valid_until_block: 5000,
        reads: READF,
    }
}
pub(super) fn own<'a>(entries: &'a [RollEntry<'a>]) -> RollRead<'a> {
    RollRead {
        token: T1,
        token_slot0: TOKEN,
        chain_id: 22779,
        key_version: 0,
        roll_seq: 3,
        rolled: 0,
        entries,
        reads: READF,
    }
}

/// MOK-0007: a proposal holds this handle's own outcome of every index; a mark rests on its skip at a final, agreed block.
#[test]
fn roll_proposed_from_own_outcomes() {
    let a = account();
    let op = &a.g.m[0].key;
    let (good, skip) = (a.outcome(0, 0, READF), a.outcome(2, 1, READF));
    assert!(matches!(
        (&good, &skip),
        (Checked::Accepted(..), Checked::Skip(_))
    ));
    let good_at_2 = a.outcome(2, 0, READF);
    let head = a.outcome(
        2,
        1,
        Reads {
            finalized: false,
            ..READF
        },
    );
    let one = a.outcome(
        2,
        1,
        Reads {
            strict_majority: false,
            ..READF
        },
    );
    read(&a.g, &[], |g| {
        let run = |o: [Option<&Checked>; 2], f: &dyn Fn(&mut RollOver)| {
            let entries = a.entries(o);
            let mut r = call(&entries);
            f(&mut r);
            a.propose(&r, &g, op)
        };
        let c = run([Some(&good), Some(&skip)], &|_| ()).unwrap();
        assert_eq!(c.len(), 2);
        assert!(c
            .iter()
            .all(|c| (&c.purpose[..], c.sender_ua) == (PURPOSE_ROLL_OVER, a.g.m[0].ua)));
        let refused = |o, f: &dyn Fn(&mut RollOver), why| assert_eq!(run(o, f).err(), Some(why));
        refused([None, Some(&skip)], &|_| (), Refused::Unaccounted(0));
        refused([Some(&good), None], &|_| (), Refused::Unaccounted(2));
        refused(
            [Some(&good), Some(&good_at_2)],
            &|_| (),
            Refused::Unaccounted(2),
        );
        refused([Some(&good), Some(&head)], &|_| (), Refused::Unconfirmed);
        refused([Some(&good), Some(&one)], &|_| (), Refused::Unconfirmed);
        refused(
            [Some(&good), Some(&skip)],
            &|r| r.reads = READ1,
            Refused::Unconfirmed,
        );

        let entries = a.entries([Some(&good), Some(&skip)]);
        let r = call(&entries);
        let by =
            |g: &GroupRead, key: &UaKey, why| assert_eq!(a.propose(&r, g, key).err(), Some(why));
        by(
            &GroupRead { reads: READ1, ..g },
            op,
            Refused::Wallet(Error::ReadNotAgreed),
        );
        let gone = GroupRead {
            accepted: word(&[1, 2]),
            ..g
        };
        by(&gone, op, Refused::Wallet(Error::NotListedMember));
        by(&g, &a.g.m[1].key, Refused::Wallet(Error::Argument)); // another wallet's key
        by(
            &GroupRead {
                ua: a.g.out.ua,
                ..g
            },
            op,
            Refused::NotThisHandle,
        );
        let shown = RollShown {
            n: 3,
            mark_count: 1,
            marks: &[2],
        };
        let alone = a.h.sign_roll_over(&r, &shown, op);
        assert_eq!(
            alone.err(),
            Some(Refused::MsigSigner),
            "the group's threshold signs"
        );
    });
}

/// A member's key that counts its uses.
pub(super) struct Counted<'a>(pub(super) &'a UaKey, pub(super) AtomicU32);
impl Signer for Counted<'_> {
    fn key_ref(&self) -> scaas_ua::wallet::KeyRef {
        self.0.key_ref()
    }
    fn sign_request(&self, r: &SignRequest) -> scaas_ua::wallet::Result<Vec<u8>> {
        self.1.fetch_add(1, Ordering::SeqCst);
        self.0.sign_request(r)
    }
    fn wallet_store(&self) -> Option<StoreId> {
        self.0.wallet_store()
    }
}
fn cosign(
    m: &Member,
    index: u16,
    p: &RollProposal,
    s: &RollProposalShown,
    first: &[u8],
) -> (Result<MemberSig, Refused>, u32) {
    let key = Counted(&m.key, AtomicU32::new(0));
    let slot = Slot::Member { index, key: &key };
    let sig = p.sign(s, first, &|_| None, &[], None, &slot);
    let n = key.1.load(Ordering::SeqCst);
    (sig, n)
}

/// MOK-0007: a wallet with no secret of the group signs what it is shown, the outcomes flagged as the proposer's word; two members'
/// signatures are the group's under the registry's rule, for the struct of their own reads.
#[test]
fn cosigner_signs_on_word_flagged() {
    let a = account();
    let entries = a.entries([None, None]);
    read(&a.g, &[], |g| {
        let c = a.control(&g);
        let mut sigs = vec![];
        for (i, m) in a.g.m.iter().enumerate().skip(1) {
            let p = RollProposal::open(&m.kk, &c[i - 1], &g, &own(&entries)).unwrap();
            let want = RollProposalShown {
                proposer: a.g.m[0].ua,
                n: 3,
                mark_count: 1,
                marks: vec![2],
                valid_until_block: 5000,
                notices: [MARKS_ARE_PERMANENT, OUTCOMES_NOT_CHECKED_HERE],
            };
            assert_eq!(p.shown(), &want);
            let asked = RollProposal::asked(&m.kk, &c[i - 1], &g).unwrap();
            let need = RollAsked {
                token: T1,
                key_version: 0,
                n: 3,
                marks: vec![2],
            };
            assert_eq!(asked, need);
            let other = RollProposalShown {
                marks: vec![],
                ..want.clone()
            };
            let (sig, uses) = cosign(m, i as u16, &p, &other, &a.g.first);
            assert_eq!((sig.err(), uses), (Some(Refused::NotShown), 0));
            sigs.push(cosign(m, i as u16, &p, &want, &a.g.first).0.unwrap());
            assert!(m.w.manifest().pqz_held.is_empty());
        }
        let hs = [0, 1, 2, 2]
            .map(|i: usize| pqz3k::entry_hash(entries[i].index, &entries[i].slot, entries[i].code));
        let hx = |b: &[u8]| format!("0x{}", hex::encode(b));
        let m = serde_json::json!({"ua": hx(&a.g.ua), "keyVersion": 0, "rollSeq": 3, "rolled": 0, "n": 3,
            "skip": [2], "entriesHash": hx(&pqz3k::entries_hash(&hs)), "validUntilBlock": 5000, "chainUid": hx(&CU)});
        let td = scaas_typed_data("PqzRollOver", None, &T1, 22779, &CU, &m).unwrap();
        let all = msig_combine(&a.g.first, &|_, _| None, &sigs).unwrap();
        let keys = |id: [u8; 32]| {
            let m = a.g.m.iter().find(|m| m.ua == id)?;
            Some((0x0130u16, m.key.key_data()))
        };
        let ok = |digest: &[u8; 32]| {
            let purpose = scaas_ua::purpose_tag("zether-auth").unwrap();
            let d = scaas_ua::Domain {
                generation: 1,
                chain_id: 1,
                registry: [0; 20],
                chain_uid: CU,
            };
            scaas_ua::ua_portable::check_authorization(
                &a.g.first,
                &a.g.ua,
                &purpose,
                digest,
                &all.signature,
                &all.members,
                &d,
                &keys,
                Some(&|_, _| true),
            )
            .is_ok()
        };
        assert!(ok(&td.digest().unwrap()));
        assert!(!ok(&[7; 32]));
    });
}

/// MOK-0007: every field but the three the proposer chooses is the cosigner's own read's, `entriesHash` recomputed from its bytes;
/// the signer is a listed member by an agreed read.
#[test]
fn cosigner_recomputes_entries_hash() {
    let a = account();
    let entries = a.entries([None, None]);
    let me = &a.g.m[1];
    read(&a.g, &[], |g| {
        let c = a.control(&g).remove(0);
        let open = |c: &SealedContainer, g: &GroupRead, r: &RollRead| {
            RollProposal::open(&me.kk, c, g, r).err()
        };
        let good = own(&entries);
        assert_eq!(open(&c, &g, &good), None, "control");
        let differs = |r: RollRead| assert_eq!(open(&c, &g, &r), Some(Refused::NotShown));
        differs(RollRead {
            token: [0xa2; 20],
            ..good
        });
        differs(RollRead {
            chain_id: 1,
            ..good
        });
        differs(RollRead {
            key_version: 1,
            ..good
        });
        differs(RollRead {
            roll_seq: 4,
            ..good
        });
        let mut other = entries;
        other[0].code = entries[2].code;
        differs(RollRead {
            entries: &other,
            ..good
        });
        let mut slots = entries;
        slots[1].slot[31] ^= 1;
        differs(RollRead {
            entries: &slots,
            ..good
        });

        let short = RollRead {
            entries: &entries[..2],
            ..good
        };
        assert!(
            matches!(open(&c, &g, &short), Some(Refused::Input(_))),
            "past its slots"
        );
        let moved = RollRead { rolled: 1, ..good };
        assert!(matches!(open(&c, &g, &moved), Some(Refused::Input(_))));
        let closed = RollRead {
            token_slot0: [0; 32],
            ..good
        };
        assert_eq!(open(&c, &g, &closed), Some(Refused::NoOpening));
        assert_eq!(
            open(
                &c,
                &g,
                &RollRead {
                    reads: READ1,
                    ..good
                }
            ),
            Some(Refused::Unconfirmed)
        );

        let w = |e| Some(Refused::Wallet(e));
        let one = GroupRead { reads: READ1, ..g };
        assert_eq!(open(&c, &one, &good), w(Error::ReadNotAgreed));
        let gone = GroupRead {
            accepted: word(&[1, 2]),
            ..g
        };
        assert_eq!(open(&c, &gone, &good), w(Error::NotListedMember));
        // another group of the same members, another chain
        let ab = structure(&[&a.g.m[0], me], 2);
        let ua = scaas_ua::derive_ua(0x0120, &ab, false).unwrap();
        let foreign = GroupRead {
            ua,
            structure: &ab,
            ..g
        };
        assert_eq!(open(&c, &foreign, &good), Some(Refused::NotShown));
        let mut chain = g;
        chain.registry.chain_uid[0] ^= 1;
        assert_eq!(open(&c, &chain, &good), Some(Refused::NotShown));

        // the proposer's own three fields changed, or its hash: the container signed by a listed member all the same
        let to = Recipient::ua(0x0130, &me.key.key_data(), 0, &me.kk.kem_pk()).unwrap();
        let x = scaas_ua::wallet::ContainerExpect {
            purpose: PURPOSE_ROLL_OVER,
            sender: scaas_ua::wallet::ExpectedSender::Ua(a.g.m[0].ua),
            recipient: me.kk.recipient(),
        };
        let pt = me
            .kk
            .open_container(&c, &x, &|_| None, &|_| None, None)
            .unwrap();
        let v: Value = serde_json::from_slice(&pt).unwrap();
        let sealed = |v: &Value, purpose: &str| {
            let by = ContainerSigner::Key(&a.g.m[0].key);
            seal_container(&to, purpose, &by, 1, v.to_string().as_bytes(), None).unwrap()
        };
        assert_eq!(
            open(&sealed(&v, PURPOSE_ROLL_OVER), &g, &good),
            None,
            "control"
        );
        assert!(open(&sealed(&v, "scaas/pqz-share/v1"), &g, &good).is_some());
        let with = |f: &dyn Fn(&mut Value)| {
            let mut v = v.clone();
            f(&mut v);
            open(&sealed(&v, PURPOSE_ROLL_OVER), &g, &good)
        };
        let hash = Value::from(format!("0x{}", hex::encode([7; 32])));
        assert_eq!(
            with(&|v| v["message"]["entriesHash"] = hash.clone()),
            Some(Refused::NotShown)
        );
        assert_eq!(
            with(&|v| v["message"]["skip"] = serde_json::json!([])),
            Some(Refused::NotShown)
        );
        assert_eq!(with(&|v| v["extra"] = 1.into()), Some(Refused::NotShown));
        assert_eq!(
            with(&|v| v["message"]["n"] = 2.into()),
            Some(Refused::NotShown),
            "the mark rolled no more"
        );
        for bad in [
            &|v: &mut Value| v["message"]["n"] = 1.into(),
            &|v: &mut Value| v["message"]["n"] = "3".into(),
        ] as [&dyn Fn(&mut Value); 2]
        {
            assert!(matches!(with(bad), Some(Refused::Input(_))));
        }
    });
}

/// MOK-0006: the auditor is the one in force for that entry, by the entry's own bytes, at the version its blob names, read at a final
/// block; else the check did not run. A group's handle takes no auditor by its caller's word.
#[cfg(feature = "vectors")]
#[test]
fn auditor_of_the_entry() {
    use scaas_ua::pqz3k::EntryAuditor;
    unlock();
    let o = load(&format!("pqz/{}opening.json", set_dir()));
    let x = opening_row(&o);
    let handle = |kind| {
        let s = Scope {
            kind,
            ..scope(x.to_ua, x.cu, None, 0)
        };
        PqzKeyHandle::vectors_from_secrets(&x.seed_t, &x.ok_t, &s).unwrap()
    };
    let code = code_of(&x.to_ua, &[0, 0], &x.leg);
    let amount = (0..)
        .zip(&x.digits)
        .map(|(i, d)| u64::from(*d) << (4 * i))
        .sum();
    let keys = AuditorKeys {
        ua: x.a_ua,
        pk: &x.pk_a[..],
        kem_pk: &x.kem_a,
    };
    let c = Credit {
        token: x.token,
        reads: READF,
        ..credit(x.token, 4, &code)
    };
    let named = Credit {
        auditor: Some(LandingAuditor { version: 0, keys }),
        ..c
    };
    let h = handle(0x0120);
    accepted(handle(0x0130).check(&named), amount);
    // the same keys said to be of another version than the blob names: no outcome, so nothing a mark could be signed of
    let later = Credit {
        auditor: Some(LandingAuditor { version: 1, keys }),
        ..c
    };
    let got = handle(0x0130).check(&later).err();
    assert_eq!(got, Some(Refused::Input(NOT_CHECKED)));
    assert!(
        matches!(h.check(&named), Err(Refused::Input(_))),
        "the caller's auditor"
    );

    let b_ua = [0xbb; 32];
    // A replaced by B: the entry is still A's
    let replaced = EntryAuditor {
        epoch: 1,
        current: b_ua,
        entry: Some((&code[1..], x.a_ua)),
        version: 0,
        keys,
    };
    accepted(h.check_entry(&c, Some(&replaced)), amount);
    let first = EntryAuditor {
        epoch: 0,
        current: x.a_ua,
        entry: None,
        ..replaced
    };
    accepted(h.check_entry(&c, Some(&first)), amount);
    let not_checked = |c: &Credit, a: Option<EntryAuditor>| {
        let got = h.check_entry(c, a.as_ref());
        assert_eq!(got.err(), Some(Refused::Input(NOT_CHECKED)));
    };
    not_checked(&c, None);
    not_checked(
        &c,
        Some(EntryAuditor {
            entry: None,
            ..replaced
        }),
    );
    not_checked(
        &c,
        Some(EntryAuditor {
            entry: Some((&code[2..], x.a_ua)),
            ..replaced
        }),
    );
    not_checked(
        &c,
        Some(EntryAuditor {
            entry: Some((&code[1..], b_ua)),
            ..replaced
        }),
    );
    not_checked(
        &c,
        Some(EntryAuditor {
            version: 1,
            ..replaced
        }),
    );
    not_checked(
        &c,
        Some(EntryAuditor {
            current: b_ua,
            ..first
        }),
    );
    let head = Reads {
        finalized: false,
        ..READF
    };
    not_checked(&Credit { reads: head, ..c }, Some(replaced));
    let one = Reads {
        strict_majority: false,
        ..READF
    };
    not_checked(&Credit { reads: one, ..c }, Some(replaced));
}

/// A member that is itself an `msig`: its leaves get the proposal by its own agreed read, and its slot is signed only with that read in
/// hand, never on its first structure for want of one.
#[test]
fn a_leaf_of_an_inner_group_cosigns() {
    use scaas_ua::ua_portable::{MsigMember, MsigStructure};
    let inner = group(2);
    let op = group(2);
    let (me, op) = (&inner.m[0], &op.m[0]);
    let mut members: Vec<_> = [(op.ua, 0x0130), (inner.ua, 0x0120)]
        .map(|(id, kind)| MsigMember {
            kind,
            id,
            weight: 1,
        })
        .into();
    members.sort_by_key(|m| m.id);
    let at = members.iter().position(|m| m.id == inner.ua).unwrap() as u16;
    let first = MsigStructure {
        threshold: 2,
        members,
    }
    .key_data();
    let ua = scaas_ua::derive_ua(0x0120, &first, false).unwrap();
    let k = op.w.draw_pqz_opening_key(&ua, 0, &ON_T1).unwrap();
    let r = record(&k);
    let h = k.admit(&r).unwrap();
    let code = credit_to(&h, &ua, &CU, &T1, 9, Plant::Honest, 1);
    let good = h.check_entry(&credit(T1, 0, &code), None).unwrap();
    let e = |outcome| RollEntry {
        index: 0,
        slot: SLOT,
        code: Some(&code[..]),
        outcome,
    };
    read(&inner, &[], |i| {
        let g = GroupRead {
            ua,
            structure: &first,
            ..i
        };
        let entries = [e(Some(&good))];
        let r = RollOver {
            n: 1,
            marks: &[],
            ..call(&entries)
        };
        let shown = RollShown {
            n: 1,
            mark_count: 0,
            marks: &[],
        };
        let propose = |inner: &[GroupRead], to: [u8; 32]| {
            h.propose_roll_over(&r, &shown, &g, inner, &[to], &op.key)
        };
        let not_listed = Some(Refused::Wallet(Error::NotListedMember));
        assert_eq!(propose(&[], me.ua).err(), not_listed);
        assert_eq!(propose(&[i], inner.out.ua).err(), not_listed);
        let gone = GroupRead {
            accepted: word(&[1]),
            ..i
        };
        assert_eq!(propose(&[gone], me.ua).err(), not_listed);
        let one = GroupRead { reads: READ1, ..i };
        assert_eq!(
            propose(&[one], me.ua).err(),
            Some(Refused::Wallet(Error::ReadNotAgreed))
        );
        let c = propose(&[i], me.ua).unwrap().remove(0);

        let read = [e(None)];
        let p = RollProposal::open(&me.kk, &c, &g, &own(&read)).unwrap();
        let firsts = |id: [u8; 32]| (id == inner.ua).then(|| inner.first.clone());
        let sign = |reads: &[GroupRead]| {
            let members: Vec<(u16, &dyn Signer)> = (0u16..)
                .zip(&inner.m)
                .map(|(i, m)| (i, &m.key as _))
                .collect();
            p.sign(
                p.shown(),
                &first,
                &firsts,
                reads,
                None,
                &Slot::Msig { index: at, members },
            )
        };
        assert_eq!(sign(&[]).err(), Some(Refused::Wallet(Error::ReadNotAgreed)));
        assert_eq!(
            sign(&[one]).err(),
            Some(Refused::Wallet(Error::ReadNotAgreed))
        );
        assert_eq!(sign(&[i]).unwrap().members.len(), 2);
    });
}
