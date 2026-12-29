// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! A group's debits (`pqz3k/handle/propose_debit.rs`; MOK-0009, MOK-0010, MOK-0003's cosigner): what the operator proposes and to
//! whom, and that a cosigner, with no secret of the group, signs only what it rebuilt, verified and was shown. UNAUDITED.
use super::backup::{
    draw, group, member, read, record, structure, word, Group, CU, ON_T1, REG, T1,
};
use super::debit::{
    counters, digest, hundred, own_parts, record as scoped, terms, verifies, who, AUDITOR, BOB,
};
use super::roll::{Counted, TOKEN};
use super::*;
use pqz_ffi::stmt as st;
use scaas_ua::facade::pqz::{envelope_binding, Mode, PqzEnvelope};
use scaas_ua::pqz3k::{
    drop_followed_debits, AccountRead, Action, DebitProof, DebitProposal, DebitProposalShown,
    DebitRead, DebitShown, DebitTerms, HeldOpeningKey, KeptProposal, ProvenDebit, ReaderKeys,
    ReaderRecord, Unwrap, MIGRATION_EMPTIES_ON_WORD, NEW_KEY_ON_WORD, OUTCOMES_NOT_CHECKED_HERE,
    PURPOSE_DEBIT,
};
use scaas_ua::ua_portable::{encode_member_sigs, MemberSig};
use scaas_ua::wallet::{
    msig_combine, msig_sig, scaas_typed_data, seal_container, ContainerSigner, GroupRead,
    MemberKem, Recipient, SealedContainer, Slot,
};
use std::sync::atomic::{AtomicU32, Ordering};

/// The control's terms: fee word 5, 2 of it to a beneficiary, on the group's registry.
pub(super) fn due(ctr: u64, p_last: u64) -> DebitTerms {
    DebitTerms {
        registry: REG.registry,
        ..terms(ctr, p_last)
    }
}
/// The keys of a single-key reader's record on `T1`, as `reads` gave it.
fn keys_of(words: &str, reads: Reads) -> ReaderKeys {
    let w = who(words);
    let h = w.at(Some(T1), 0);
    w.read_at(&scoped(&h, &h.pk(), &h.open_kem_pk()), reads)
}

/// The operator's handle at version 0 and the readers: `to` single, `aud` the token's auditor.
pub(super) struct Set {
    pub(super) g: Group,
    pub(super) h: PqzKeyHandle,
    pub(super) to: ReaderKeys,
    pub(super) aud: ReaderKeys,
}
pub(super) fn admitted(k: HeldOpeningKey) -> PqzKeyHandle {
    let r = record(&k);
    k.admit(&r).unwrap()
}
pub(super) fn set() -> Set {
    let g = group(3);
    Set {
        h: admitted(draw(&g, &ON_T1)),
        g,
        to: keys_of(BOB, READF),
        aud: keys_of(AUDITOR, READF),
    }
}
/// Whom the token pays its verifier's fee, as a cosigner reads it.
const VERIFIER: [u8; 32] = [0x5e; 32];
/// The account of 100 at index 0 that never debited, as a cosigner reads it.
pub(super) fn own<'a>(
    pk: &'a [u8],
    win: &'a [WindowEntry<'a>],
    to: Option<&'a ReaderKeys>,
    auditor: Option<&'a ReaderKeys>,
) -> DebitRead<'a> {
    DebitRead {
        token: T1,
        token_slot0: TOKEN,
        chain_id: 22779,
        key_version: 0,
        pk,
        send_counter: 0,
        last_debit: 0,
        own: None,
        p_last: 0,
        window: win,
        confidential_fee: 2,
        verifier_fee: 3,
        verifier_ua: VERIFIER,
        to,
        auditor,
        reads: READF,
    }
}
pub(super) fn all(
    b: &ProvenDebit,
    p: u64,
    shield_in: u64,
    t: DebitTerms,
    action: Action,
) -> DebitShown {
    assert_eq!(b.p(), p);
    DebitShown {
        token: T1,
        terms: t,
        p,
        shield_in,
        action,
    }
}
impl Set {
    fn propose(&self, b: &ProvenDebit, s: &DebitShown, g: &GroupRead) -> Vec<SealedContainer> {
        let to = [self.g.m[1].ua, self.g.m[2].ua];
        self.h
            .propose_debit(b, s, None, g, &[], &to, &self.g.m[0].key)
            .unwrap()
    }
    /// 30 to `to` from the account of 100 with `shieldIn` 7, a copy to the auditor: proven, its terms, its containers.
    fn control(
        &self,
        mode: Mode,
        g: &GroupRead,
    ) -> (ProvenDebit, DebitShown, Vec<SealedContainer>) {
        let (win, t) = (hundred(T1), due(0, 0));
        let mut d = deb(T1, 0, None, &win);
        d.shield_in = 7;
        let (to, aud) = (&self.to, Some(&self.aud));
        let b = self.h.prove_transfer(&d, &t, to, aud, 30, mode).unwrap();
        let action = Action::Transfer {
            to_ua: self.to.ua(),
            amount: 30,
            mode,
            auditor_ua: Some(self.aud.ua()),
        };
        let s = all(&b, 1, 7, t, action);
        let c = self.propose(&b, &s, g);
        (b, s, c)
    }
    /// The plaintext of `c`, sealed to member `i`.
    fn payload(&self, i: usize, c: &SealedContainer) -> Value {
        let kk = &self.g.m[i].kk;
        let x = scaas_ua::wallet::ContainerExpect {
            purpose: PURPOSE_DEBIT,
            sender: scaas_ua::wallet::ExpectedSender::Ua(self.g.m[0].ua),
            recipient: kk.recipient(),
        };
        let pt = kk.open_container(c, &x, &|_| None, &|_| None, None);
        serde_json::from_slice(&pt.unwrap()).unwrap()
    }
    /// `v` in a container of the operator to member 1.
    fn sealed(&self, v: &Value) -> SealedContainer {
        let me = &self.g.m[1];
        let to = Recipient::ua(0x0130, &me.key.key_data(), 0, &me.kk.kem_pk()).unwrap();
        let by = ContainerSigner::Key(&self.g.m[0].key);
        seal_container(&to, PURPOSE_DEBIT, &by, 1, v.to_string().as_bytes(), None).unwrap()
    }
    fn open<'g>(
        &self,
        c: &SealedContainer,
        g: &GroupRead<'g>,
        r: &DebitRead,
    ) -> Result<DebitProposal<'g>, Refused> {
        DebitProposal::open(&self.g.m[1].kk, c, g, r)
    }
    /// Members 1 and 2 sign what they are shown; together they are the group's word on `b` under the registry's rule. Gives what
    /// member 1 keeps of it.
    fn sign_all(
        &self,
        b: &ProvenDebit,
        c: &[SealedContainer],
        g: &GroupRead,
        r: &DebitRead,
    ) -> Vec<KeptProposal> {
        let (mut sigs, mut first) = (vec![], vec![]);
        for (i, m) in self.g.m.iter().enumerate().skip(1) {
            let mut kept = vec![];
            let p = DebitProposal::open(&m.kk, &c[i - 1], g, r).unwrap();
            let shown = p.shown().clone();
            let key = Counted(&m.key, AtomicU32::new(0));
            let slot = Slot::Member {
                index: i as u16,
                key: &key,
            };
            let mut run = |s: &DebitProposalShown| {
                p.sign(&mut kept, s, &self.g.first, &|_| None, &[], None, &slot)
            };
            let mut other = shown.clone();
            other.debit.terms.verifier_fee += 1;
            assert_eq!(run(&other).err(), Some(Refused::NotShown));
            assert_eq!(key.1.load(Ordering::SeqCst), 0, "nothing signed");
            sigs.push(run(&shown).unwrap());
            assert_eq!(kept.len(), 1, "kept by its signature alone");
            if i == 1 {
                first = kept;
            }
            assert!(m.w.manifest().pqz_held.is_empty(), "no secret of the group");
        }
        let m = scaas_ua::facade::pqz::pqz_auth_message(b.op(), b.stmt(), b.proof(), b.auditor())
            .unwrap();
        let td = scaas_typed_data("PqzAuth", None, &T1, 22779, &CU, &m).unwrap();
        let purpose = scaas_ua::purpose_tag("zether-auth").unwrap();
        assert!(authorized(&self.g, &purpose, &td.digest().unwrap(), &sigs));
        assert!(!authorized(&self.g, &purpose, &[7; 32], &sigs));
        first
    }
}
/// Whether `sigs` are the group's word on `digest` under `purpose`, by the registry's rule.
pub(super) fn authorized(
    g: &Group,
    purpose: &[u8; 32],
    digest: &[u8; 32],
    sigs: &[MemberSig],
) -> bool {
    let all = msig_combine(&g.first, &|_, _| None, sigs).unwrap();
    let keys = |id: [u8; 32]| {
        let m = g.m.iter().find(|m| m.ua == id)?;
        Some((0x0130u16, m.key.key_data()))
    };
    let d = scaas_ua::Domain {
        generation: 1,
        chain_id: 1,
        registry: [0; 20],
        chain_uid: CU,
    };
    let (tag, slots) = (&all.signature, &all.members);
    scaas_ua::ua_portable::check_authorization(
        &g.first,
        &g.ua,
        purpose,
        digest,
        tag,
        slots,
        &d,
        &keys,
        Some(&|_, _| true),
    )
    .is_ok()
}
/// `s` with its last digit changed.
fn flip(s: &str) -> String {
    let (head, last) = s.split_at(s.len() - 1);
    format!("{head}{}", if last == "0" { "1" } else { "0" })
}
/// What a log line prints of `x`: no hidden amount.
fn quiet(x: &impl core::fmt::Debug, name: &str) {
    assert_eq!(format!("{x:?}"), name);
}

/// MOK-0010 step 5: every term of an op 1, a burn, an unwrap and a refresh is in what each cosigner is shown, the amount as the
/// leg has it, each fee apart with its payee, the outcomes flagged as the proposer's word on every one; then both sign.
#[test]
fn cosigner_shows_every_term_and_fee() {
    let a = set();
    let (win, pk) = (hundred(T1), a.h.pk());
    read(&a.g, &[], |g| {
        let want = |s: DebitShown| DebitProposalShown {
            proposer: a.g.m[0].ua,
            key_version: 0,
            debit: s,
            verifier_ua: VERIFIER,
            relay: None,
            migrates_to: None,
            notices: vec![OUTCOMES_NOT_CHECKED_HERE],
        };
        for mode in [Mode::Hash, Mode::Bundle] {
            let r = own(&pk, &win, Some(&a.to), Some(&a.aud));
            let (b, s, c) = a.control(mode, &g);
            let p = a.open(&c[0], &g, &r).unwrap();
            assert_eq!(p.shown(), &want(s));
            quiet(p.shown(), "DebitProposalShown");
            quiet(&p.shown().debit, "DebitShown");
            quiet(&p.shown().debit.action, "Action");
            let asked = DebitProposal::asked(&a.g.m[1].kk, &c[0], &g).unwrap();
            assert_eq!((asked.to_ua, asked.p), (Some(a.to.ua()), 1));
            assert_eq!((asked.token, asked.key_version), (T1, 0));
            a.sign_all(&b, &c, &g, &r);
        }

        let t = due(0, 0);
        let u = Unwrap {
            underlying: [0x77; 20],
            min_out: 11,
        };
        for unwrap in [None, Some(u)] {
            let d = deb(T1, 0, None, &win);
            let b = a.h.prove_burn(&d, &t, 12, [0xd0; 32], unwrap).unwrap();
            let action = Action::Burn {
                amount: 12,
                recipient: [0xd0; 32],
                unwrap,
            };
            let s = all(&b, 1, 0, t, action);
            let c = a.propose(&b, &s, &g);
            let r = own(&pk, &win, None, None);
            assert_eq!(a.open(&c[0], &g, &r).unwrap().shown(), &want(s));
            assert!(a.payload(1, &c[0])["legSeed"].is_null(), "no hidden leg");
            a.sign_all(&b, &c, &g, &r);
        }
        // PQP-0005: a leg to the pool's sink is not a cosigner's to sign here
        let sink = scaas_ua::pqz_pool_sink();
        let d = deb(T1, 0, None, &win);
        let b = a.h.prove_burn(&d, &t, 12, sink, None).unwrap();
        let action = Action::Burn {
            amount: 12,
            recipient: sink,
            unwrap: None,
        };
        let c = a.propose(&b, &all(&b, 1, 0, t, action), &g);
        let x = a.open(&c[0], &g, &own(&pk, &win, None, None));
        assert_eq!(x.err(), Some(Refused::Wallet(Error::Argument)));
        // a refresh of `shieldIn` alone, no beneficiary: the verifier's fee is its only one
        let t = DebitTerms {
            beneficiary_ua: [0; 32],
            ..t
        };
        let mut d = deb(T1, 0, None, &[]);
        d.shield_in = 9;
        let b = a.h.prove_refresh(&d, &t).unwrap();
        let s = all(&b, 0, 9, t, Action::Refresh);
        let c = a.propose(&b, &s, &g);
        let r = own(&pk, &win, None, None);
        assert_eq!(a.open(&c[0], &g, &r).unwrap().shown(), &want(s));
        a.sign_all(&b, &c, &g, &r);
    });
}

/// A relayed debit: the relayer, its fee and payee are shown when the signature binds them, as 0 when it does not; another envelope
/// than the one the debit is bound to is refused at both ends.
#[test]
fn relay_envelope_is_shown_and_bound() {
    let a = set();
    let (win, pk) = (hundred(T1), a.h.pk());
    let mut e = PqzEnvelope {
        from: a.g.ua,
        batch: [0; 32],
        nonce: pqz_ffi::stmt::u64_word(4),
        valid_until: pqz_ffi::stmt::u64_word(9_000),
        mode: [0; 32],
        relayer: [0x0e; 32],
        fee: pqz_ffi::stmt::u64_word(6),
        fee_recipient: [0x0f; 32],
    };
    read(&a.g, &[], |g| {
        for bits in [0u8, 3] {
            e.mode[31] = bits;
            let t = DebitTerms {
                envelope_binding: envelope_binding(22779, &CU, &T1, &e),
                ..due(0, 0)
            };
            let d = deb(T1, 0, None, &win);
            let b = a.h.prove_burn(&d, &t, 12, [0xd0; 32], None).unwrap();
            let action = Action::Burn {
                amount: 12,
                recipient: [0xd0; 32],
                unwrap: None,
            };
            let s = all(&b, 1, 0, t, action);
            let run = |e: Option<&PqzEnvelope>| {
                let to = [a.g.m[1].ua];
                a.h.propose_debit(&b, &s, e, &g, &[], &to, &a.g.m[0].key)
            };
            let c = run(Some(&e)).unwrap().remove(0);
            let r = own(&pk, &win, None, None);
            let shown = a.open(&c, &g, &r).unwrap().shown().relay.unwrap();
            let bound = |w: [u8; 32]| if bits == 3 { w } else { [0; 32] };
            assert_eq!(
                shown,
                PqzEnvelope {
                    relayer: bound(e.relayer),
                    fee_recipient: bound(e.fee_recipient),
                    ..e
                }
            );
            let other = PqzEnvelope { fee: [1; 32], ..e };
            for x in [None, Some(&other)] {
                assert!(matches!(run(x), Err(Refused::Input(_))));
            }
            let v = a.payload(1, &c);
            let with = |f: &dyn Fn(&mut Value)| {
                let mut v = v.clone();
                f(&mut v);
                a.open(&a.sealed(&v), &g, &r).err()
            };
            assert_eq!(with(&|_| ()), None, "control");
            let ones = Value::from(format!("0x{}", hex::encode([1; 32])));
            for k in ["relayer", "fee", "feeRecipient", "nonce", "from"] {
                let bad = with(&|v| v["envelope"][k] = ones.clone());
                assert_eq!(bad, Some(Refused::Proposal), "{k}");
            }
            let gone = with(&|v| v["envelope"] = Value::Null);
            assert_eq!(gone, Some(Refused::Proposal));
        }
    });
}

/// MOK-0009: one container for each cosigner asked, the leg seed in it alone, opened by no other member; nothing is sealed to a UA
/// that is not a cosigner in force with a checked KEM record, nor on one node's read.
#[test]
fn leg_seed_sealed_per_cosigner_in_force() {
    let a = set();
    read(&a.g, &[], |g| {
        let (b, s, c) = a.control(Mode::Hash, &g);
        assert!(c.iter().all(|c| c.purpose == PURPOSE_DEBIT));
        let seed = a.payload(1, &c[0])["legSeed"].clone();
        assert_eq!(seed.as_str().unwrap().len(), 66);
        assert_eq!(seed, a.payload(2, &c[1])["legSeed"]);
        assert!(DebitProposal::asked(&a.g.m[2].kk, &c[0], &g).is_err());
        let hidden = hex::decode(&seed.as_str().unwrap()[2..]).unwrap();
        for public in [b.stmt(), b.proof(), b.memo(), &b.openings().concat()] {
            assert!(!public.windows(32).any(|w| w == hidden));
        }

        let uses = a.h.secret_loads();
        let run = |g: &GroupRead, to: [u8; 32], why: Error| {
            let key = &a.g.m[0].key;
            let x =
                a.h.propose_debit(&b, &s, None, g, &[], &[a.g.m[1].ua, to], key);
            assert_eq!(x.err(), Some(Refused::Wallet(why)));
            assert_eq!(a.h.secret_loads(), uses, "no leg seed made");
        };
        let m2 = a.g.m[2].ua;
        run(&g, a.g.out.ua, Error::NotListedMember);
        run(&GroupRead { reads: READ1, ..g }, m2, Error::ReadNotAgreed);
        let gone = GroupRead {
            accepted: word(&[0, 1]),
            ..g
        };
        run(&gone, m2, Error::NotListedMember);
        let off = GroupRead {
            version: 1,
            enabled: word(&[0, 1]),
            ..g
        };
        run(&off, m2, Error::NotListedMember);
        // a valid KEM record of another holder under the member's UA
        let kem = [
            MemberKem {
                ua: a.g.m[1].ua,
                version: 0,
                record: &a.g.m[1].record,
            },
            MemberKem {
                ua: m2,
                version: 0,
                record: &a.g.out.record,
            },
        ];
        run(&GroupRead { kem: &kem, ..g }, m2, Error::MemberKemRecord);

        // what the wallet showed, another handle's debit, another group
        let key = &a.g.m[0].key;
        let to = [a.g.m[1].ua];
        let mut other = s;
        other.p += 1;
        let x = a.h.propose_debit(&b, &other, None, &g, &[], &to, key);
        assert_eq!(x.err(), Some(Refused::NotShown));
        let shared = scaas_ua::wallet::PqzHeldOpening {
            token: None,
            ..ON_T1
        };
        let h2 = admitted(draw(&a.g, &shared));
        let x = h2.propose_debit(&b, &s, None, &g, &[], &to, key);
        assert_eq!(x.err(), Some(Refused::NotThisHandle));
    });
}

/// A listed member that is itself an `msig`: both its leaves get the seed, check and sign its one slot; a leaf that is not accepted
/// gets none.
#[test]
fn leg_seed_sealed_to_inner_leaves() {
    use scaas_ua::ua_portable::{MsigMember, MsigStructure};
    let a = set();
    let (x, y) = (member(), member());
    let mut leaves = [&x, &y];
    leaves.sort_by_key(|m| m.ua);
    let inner = structure(&leaves, 2);
    let inner_ua = scaas_ua::derive_ua(0x0120, &inner, false).unwrap();
    let op = &a.g.m[0];
    let mut members = [(0x0130, op.ua), (0x0120, inner_ua)];
    members.sort_by_key(|m| m.1);
    let at = members.iter().position(|m| m.0 == 0x0120).unwrap() as u16;
    let list = members.iter().map(|(kind, id)| MsigMember {
        kind: *kind,
        id: *id,
        weight: 1,
    });
    let first = MsigStructure {
        threshold: 2,
        members: list.collect(),
    }
    .key_data();
    let ua = scaas_ua::derive_ua(0x0120, &first, false).unwrap();
    let h = admitted(op.w.draw_pqz_opening_key(&ua, 0, &ON_T1).unwrap());
    let kem = [leaves[0], leaves[1], op].map(|m| MemberKem {
        ua: m.ua,
        version: 0,
        record: &m.record,
    });
    let of = |ua, structure, accepted| GroupRead {
        registry: REG,
        ua,
        structure,
        version: 0,
        enabled: [0; 32],
        accepted,
        kem: &kem,
        used_keys: &[],
        reads: READF,
    };
    let (g, gi) = (
        of(ua, &first, word(&[0, 1])),
        of(inner_ua, &inner, word(&[0, 1])),
    );
    let (win, t) = (hundred(T1), due(0, 0));
    let d = deb(T1, 0, None, &win);
    let b = h
        .prove_transfer(&d, &t, &a.to, None, 30, Mode::Hash)
        .unwrap();
    let action = Action::Transfer {
        to_ua: a.to.ua(),
        amount: 30,
        mode: Mode::Hash,
        auditor_ua: None,
    };
    let s = all(&b, 1, 0, t, action);
    let to = leaves.map(|m| m.ua);
    let run = |gi: &GroupRead| h.propose_debit(&b, &s, None, &g, &[*gi], &to, &op.key);
    let half = GroupRead {
        accepted: word(&[0]),
        ..gi
    };
    let no = Some(Refused::Wallet(Error::NotListedMember));
    assert_eq!(run(&half).err(), no);
    let c = run(&gi).unwrap();
    let pk = h.pk();
    let r = own(&pk, &win, Some(&a.to), None);
    let p: Vec<_> = leaves
        .iter()
        .zip(&c)
        .map(|(m, c)| DebitProposal::open(&m.kk, c, &g, &r).unwrap())
        .collect();
    assert_eq!(p[0].shown(), p[1].shown());
    let slot = Slot::Msig {
        index: at,
        members: vec![(0, &leaves[0].key), (1, &leaves[1].key)],
    };
    let of_inner = |id: [u8; 32]| (id == inner_ua).then(|| inner.clone());
    let sign = |reads: &[GroupRead]| {
        let shown = p[0].shown().clone();
        p[0].sign(&mut vec![], &shown, &first, &of_inner, reads, None, &slot)
    };
    let unread = Some(Refused::Wallet(Error::ReadNotAgreed));
    assert_eq!(sign(&[]).err(), unread);
    let theirs = sign(&[gi]).unwrap();

    // with the operator's own slot the debit is the group's
    let mine = [Slot::Member {
        index: 1 - at,
        key: &op.key,
    }];
    let c = h.propose_debit(&b, &s, None, &g, &[], &[op.ua], &op.key);
    let p = DebitProposal::open(&op.kk, &c.unwrap()[0], &g, &r).unwrap();
    let shown = p.shown().clone();
    let mine = p
        .sign(&mut vec![], &shown, &first, &of_inner, &[], None, &mine[0])
        .unwrap();
    let all = msig_combine(&first, &|_, _| None, &[theirs, mine]).unwrap();
    let m = scaas_ua::facade::pqz::pqz_auth_message(1, b.stmt(), b.proof(), b.auditor()).unwrap();
    let td = scaas_typed_data("PqzAuth", None, &T1, 22779, &CU, &m).unwrap();
    let d = scaas_ua::Domain {
        generation: 1,
        chain_id: 1,
        registry: [0; 20],
        chain_uid: CU,
    };
    let keys = |id: [u8; 32]| match id == inner_ua {
        true => Some((0x0120, inner.clone())),
        false => {
            let m = [op, leaves[0], leaves[1]]
                .into_iter()
                .find(|m| m.ua == id)?;
            Some((0x0130, m.key.key_data()))
        }
    };
    scaas_ua::ua_portable::check_authorization(
        &first,
        &ua,
        &scaas_ua::purpose_tag("zether-auth").unwrap(),
        &td.digest().unwrap(),
        &all.signature,
        &all.members,
        &d,
        &keys,
        Some(&|_, _| true),
    )
    .unwrap();
}

/// MOK-0010 steps 1 and 2: one changed field of the container, or of what this wallet read, and nothing is signed.
#[test]
fn cosigner_rebuilds_statement() {
    let a = set();
    let (win, pk) = (hundred(T1), a.h.pk());
    read(&a.g, &[], |g| {
        let (_, _, c) = a.control(Mode::Hash, &g);
        let good = own(&pk, &win, Some(&a.to), Some(&a.aud));
        let v = a.payload(1, &c[0]);
        let with = |f: &dyn Fn(&mut Value)| {
            let mut v = v.clone();
            f(&mut v);
            a.open(&a.sealed(&v), &g, &good).err()
        };
        assert_eq!(with(&|_| ()), None, "control");
        let no = Some(Refused::Proposal);
        for k in ["stmt", "proof", "ownTag", "memo", "legSeed"] {
            let s = flip(v[k].as_str().unwrap());
            assert_eq!(with(&|v| v[k] = s.clone().into()), no, "{k}");
        }
        for i in 0..2 {
            let s = flip(v["openings"][i].as_str().unwrap());
            assert_eq!(with(&|v| v["openings"][i] = s.clone().into()), no);
        }
        for k in v["message"].as_object().unwrap().keys() {
            let new = match v["message"][k].as_str() {
                Some(s) => flip(s),
                None => "1".into(),
            };
            assert_eq!(with(&|v| v["message"][k] = new.clone().into()), no, "{k}");
        }
        assert_eq!(with(&|v| v["legSeed"] = Value::Null), no, "no leg seed");
        assert_eq!(with(&|v| v["keyVersion"] = 1.into()), no);
        assert_eq!(with(&|v| v["amount"] = 31.into()), no, "a stated amount");
        for e in [
            "mtxConfidentialTransferSingle",
            "mtxUnshield",
            "mtxConfidentialTransfer",
        ] {
            assert_eq!(with(&|v| v["entry"] = e.into()), no, "{e}");
        }
        let u = serde_json::json!({"underlying": format!("0x{}", "77".repeat(20)), "minOut": 1});
        assert_eq!(with(&|v| v["unwrap"] = u.clone()), no);

        let read = |r: DebitRead| a.open(&c[0], &g, &r).err();
        assert_eq!(read(good), None, "control");
        let mut slot = TRIVIAL;
        slot[19] ^= 1;
        let more = [we(T1, 0, slot, None, None)];
        let other_pk = a.to.clone();
        let (bob, aud) = (who(BOB).at(Some(T1), 0), Some(&a.aud));
        let bob_pk = bob.pk();
        for (r, what) in [
            (
                DebitRead {
                    chain_id: 1,
                    ..good
                },
                "the chain",
            ),
            (
                DebitRead {
                    key_version: 1,
                    ..good
                },
                "the key version",
            ),
            (
                DebitRead {
                    pk: &bob_pk,
                    ..good
                },
                "the registered key",
            ),
            (
                DebitRead {
                    send_counter: 1,
                    ..good
                },
                "the counter",
            ),
            (
                DebitRead {
                    window: &more,
                    ..good
                },
                "the window",
            ),
            (
                DebitRead {
                    confidential_fee: 1,
                    ..good
                },
                "a fee",
            ),
            (
                DebitRead {
                    verifier_fee: 4,
                    ..good
                },
                "the verifier's fee",
            ),
            (
                DebitRead {
                    to: aud,
                    auditor: Some(&other_pk),
                    ..good
                },
                "the readers",
            ),
            (
                DebitRead {
                    auditor: None,
                    ..good
                },
                "the auditor off",
            ),
        ] {
            assert_eq!(read(r), no, "{what}");
        }
        let short = DebitRead {
            window: &[],
            ..good
        };
        assert_eq!(read(short), Some(Refused::Window));
        let one = DebitRead {
            reads: READ1,
            ..good
        };
        assert_eq!(read(one), Some(Refused::Unconfirmed));
        for (words, at) in [(BOB, 0), (AUDITOR, 1)] {
            let k = keys_of(words, READ1);
            let r = match at {
                0 => DebitRead {
                    to: Some(&k),
                    ..good
                },
                _ => DebitRead {
                    auditor: Some(&k),
                    ..good
                },
            };
            assert_eq!(read(r), Some(Refused::Unconfirmed), "one node's record");
        }
        let (bob, shared) = (who(BOB), who(BOB).at(None, 0));
        let (pk2, kem2) = (shared.pk(), shared.open_kem_pk());
        let of_shared = super::debit::record(&shared, &pk2, &kem2);
        let of_shared = bob.read_at(&of_shared, READF);
        let r = DebitRead {
            to: Some(&of_shared),
            ..good
        };
        let scope = Refused::Input("a reader's record of another scope");
        assert_eq!(read(r), Some(scope));
        // the group itself, at the version debited: no migration
        let op = &a.g.m[0].w;
        let k0 = op.manifest().pqz_held[0].pqz_key_hash;
        let back = group_keys(&a.g, &op.pqz_opening_key(&k0).unwrap());
        let r = DebitRead {
            to: Some(&back),
            ..good
        };
        assert_eq!(read(r), no);
        let closed = DebitRead {
            token_slot0: [0; 32],
            ..good
        };
        assert_eq!(read(closed), Some(Refused::NoOpening));

        let group = |g: &GroupRead| a.open(&c[0], g, &good).err();
        let w = |e| Some(Refused::Wallet(e));
        assert_eq!(
            group(&GroupRead { reads: READ1, ..g }),
            w(Error::ReadNotAgreed)
        );
        let gone = GroupRead {
            accepted: word(&[1, 2]),
            ..g
        };
        assert_eq!(group(&gone), w(Error::NotListedMember));
        let ab = structure(&[&a.g.m[0], &a.g.m[1]], 2);
        let ua = scaas_ua::derive_ua(0x0120, &ab, false).unwrap();
        assert_eq!(
            group(&GroupRead {
                ua,
                structure: &ab,
                ..g
            }),
            no
        );
        let mut chain = g;
        chain.registry.chain_uid[0] ^= 1;
        assert!(group(&chain).is_some());
        let mut registry = g;
        registry.registry.registry[0] ^= 1;
        assert_eq!(group(&registry), no);
    });
}

/// The second debit folds the first one's own part: a cosigner's own read of it, never the proposal's.
#[test]
fn cosigner_reads_the_own_part_itself() {
    let a = set();
    let (win, pk) = (hundred(T1), a.h.pk());
    read(&a.g, &[], |g| {
        let (b, _, _) = a.control(Mode::Hash, &g);
        let (pu, pvf, own_tag) = own_parts(&b);
        let part = Own {
            pu: &pu,
            pvf: &pvf,
            own_tag,
            by_proof: None,
        };
        let t = due(1, 1);
        let b2 = a.h.prove_refresh(&deb(T1, 1, Some(part), &[]), &t).unwrap();
        assert!(verifies(&b2));
        let s = all(&b2, 1, 0, t, Action::Refresh);
        let c = a.propose(&b2, &s, &g);
        let good = DebitRead {
            send_counter: 1,
            last_debit: 1,
            own: Some(part),
            p_last: 1,
            window: &[],
            ..own(&pk, &win, None, None)
        };
        a.sign_all(&b2, &c, &g, &good);
        let mut other = pvf.clone();
        *other.last_mut().unwrap() ^= 1;
        let moved = Own {
            pvf: &other,
            ..part
        };
        let read = |r: DebitRead| a.open(&c[0], &g, &r).err();
        assert_eq!(
            read(DebitRead {
                own: Some(moved),
                ..good
            }),
            Some(Refused::Proposal)
        );
        assert!(read(DebitRead { own: None, ..good }).is_some());
        assert!(read(DebitRead { p_last: 0, ..good }).is_some());
    });
}

/// MOK-0017: an own part whose tag is wrong is not opened; the proof a cosigner kept of the debit that wrote it takes it, for an op 1,
/// a burn and a refresh, and the debit after it writes a right tag.
#[test]
fn own_part_by_proof() {
    let a = set();
    let (win, pk) = (hundred(T1), a.h.pk());
    read(&a.g, &[], |g| {
        let (t, d) = (due(0, 0), deb(T1, 0, None, &win));
        let burn = Action::Burn {
            amount: 12,
            recipient: [0xd0; 32],
            unwrap: None,
        };
        let debits = [
            (
                a.h.prove_burn(&d, &t, 12, [0xd0; 32], None).unwrap(),
                burn,
                83,
            ),
            (a.h.prove_refresh(&d, &t).unwrap(), Action::Refresh, 95),
        ];
        let mut all_of = vec![];
        for (b, action, left) in debits {
            let c = a.propose(&b, &all(&b, 1, 0, t, action), &g);
            let kept = a.sign_all(&b, &c, &g, &own(&pk, &win, None, None));
            all_of.push((b, kept, left));
        }
        let (b, _, c) = a.control(Mode::Hash, &g);
        let r = own(&pk, &win, Some(&a.to), Some(&a.aud));
        all_of.push((b.clone(), a.sign_all(&b, &c, &g, &r), 107 - 30 - 5));
        for (b, kept, left) in all_of {
            let (pu, pvf, mut own_tag) = own_parts(&b);
            own_tag[0] ^= 1;
            let part = Own {
                pu: &pu,
                pvf: &pvf,
                own_tag,
                by_proof: None,
            };
            let open = |o| balance(a.h.open_debit(&deb(T1, 1, Some(o), &[])));
            assert_eq!(open(part), Err(Refused::OwnPartUnproven));
            let p = kept[0].debit_proof(&a.g.m[1].kk).unwrap();
            assert_eq!((&p.stmt[..], &p.proof[..]), (b.stmt(), b.proof()));
            let taken = a.h.own_by_proof(&T1, 1, &part, &p).unwrap();
            let part = Own {
                by_proof: Some(&taken),
                ..part
            };
            assert_eq!(open(part), Ok(left));
            let next = a.h.prove_refresh(&deb(T1, 1, Some(part), &[]), &due(1, 1));
            let next = next.unwrap();
            assert!(verifies(&next));
            let (pu, pvf, own_tag) = own_parts(&next);
            let part = Own {
                pu: &pu,
                pvf: &pvf,
                own_tag,
                by_proof: None,
            };
            let d2 = deb(T1, 2, Some(part), &[]);
            assert_eq!(balance(a.h.open_debit(&d2)), Ok(left - 5), "a right tag");
        }
    });
}

/// MOK-0017: the proof is of that debit of that account by this key, and writes the very bytes the read shows; anything else is
/// `OwnPartUnproven` with no secret used, and what one proof took serves no other bytes, counter or handle.
#[test]
fn own_part_proof_must_match() {
    let a = set();
    let win = hundred(T1);
    let d = deb(T1, 0, None, &win);
    let make = |h: &PqzKeyHandle, ctr| h.prove_burn(&d, &due(ctr, 0), 12, [0xd0; 32], None);
    let b = make(&a.h, 0).unwrap();
    let of = |b: &ProvenDebit| DebitProof {
        op: b.op(),
        stmt: b.stmt().to_vec(),
        proof: b.proof().to_vec(),
    };
    let (pu, pvf, mut own_tag) = own_parts(&b);
    own_tag[0] ^= 1;
    let part = Own {
        pu: &pu,
        pvf: &pvf,
        own_tag,
        by_proof: None,
    };
    let good = of(&b);
    let taken = a.h.own_by_proof(&T1, 1, &part, &good).unwrap();
    let later = make(&a.h, 1).unwrap();
    let uses = a.h.secret_loads();
    let no = |last, own: &Own, p: &DebitProof, why: &str| {
        let x = a.h.own_by_proof(&T1, last, own, p);
        assert_eq!(x.err(), Some(Refused::OwnPartUnproven), "{why}");
    };
    let mut p = good.clone();
    let at = p.proof.len() / 2;
    p.proof[at] ^= 1;
    no(1, &part, &p, "the proof");
    no(2, &part, &good, "the counter");
    no(0, &part, &good, "an account that never debited");
    // the same own part cannot come from another counter: the statement of one, its bytes compared with its own read
    let (pu1, pvf1, _) = own_parts(&later);
    let part1 = Own {
        pu: &pu1,
        pvf: &pvf1,
        ..part
    };
    no(1, &part1, &of(&later), "proved at another counter");
    a.h.own_by_proof(&T1, 2, &part1, &of(&later)).unwrap();
    for i in 0..2 {
        let mut bytes = [pu.clone(), pvf.clone()];
        *bytes[i].last_mut().unwrap() ^= 1;
        let moved = Own {
            pu: &bytes[0],
            pvf: &bytes[1],
            ..part
        };
        no(1, &moved, &good, "a byte of the own part");
        // nor does what the proof took
        let moved = Own {
            by_proof: Some(&taken),
            ..moved
        };
        let x = a.h.open_debit(&deb(T1, 1, Some(moved), &[]));
        assert_eq!(x.err(), Some(Refused::OwnPartUnproven));
    }
    for i in [st::H_FROM, st::H_CHAIN_UID, st::H_TOKEN, st::H_ID] {
        let mut p = good.clone();
        p.stmt[32 * i + 31] ^= 1;
        no(1, &part, &p, "a word");
    }
    let next = admitted(a.g.m[0].w.draw_pqz_opening_key(&a.g.ua, 1, &ON_T1).unwrap());
    let other = make(&next, 0).unwrap();
    let (pu2, pvf2, _) = own_parts(&other);
    let part2 = Own {
        pu: &pu2,
        pvf: &pvf2,
        ..part
    };
    no(1, &part2, &of(&other), "another key version's");
    let x = a.h.own_by_proof(&[0xa2; 20], 1, &part, &good);
    assert_eq!(x.err(), Some(Refused::NotThisHandle));

    let proven = Own {
        by_proof: Some(&taken),
        ..part
    };
    let at_2 = a.h.open_debit(&deb(T1, 2, Some(proven), &[]));
    assert_eq!(at_2.err(), Some(Refused::OwnPartUnproven));
    let elsewhere = next.open_debit(&deb(T1, 1, Some(proven), &[]));
    assert_eq!(elsewhere.err(), Some(Refused::OwnPartUnproven));
    assert_eq!(a.h.secret_loads(), uses, "nothing decrypted");
    // a single key's tag has no such way
    let bob = who(BOB);
    let x = bob.at(Some(T1), 0).own_by_proof(&T1, 1, &part, &good);
    assert_eq!(x.err(), Some(Refused::NotThisHandle));
}

/// MOK-0017: a cosigner's container stays after its signature and after its debit lands, goes only when an agreed read shows a later
/// debit of the same account, and is in no backup of the wallet.
#[test]
fn cosigner_keeps_last_debit() {
    let a = set();
    let (win, pk) = (hundred(T1), a.h.pk());
    read(&a.g, &[], |g| {
        let (b, _, c) = a.control(Mode::Hash, &g);
        let r = own(&pk, &win, Some(&a.to), Some(&a.aud));
        let mut kept = a.sign_all(&b, &c, &g, &r);
        // two proposals of one counter, other accounts
        let others: [&dyn Fn(&mut KeptProposal); 4] = [
            &|k| k.container.created += 1,
            &|k| k.key_version = 1,
            &|k| k.token = [0xa2; 20],
            &|k| k.registry.registry[0] ^= 1,
        ];
        for f in others {
            let mut k = kept[0].clone();
            f(&mut k);
            kept.push(k);
        }
        let own_len = a.g.m[1].w.manifest().to_json().len();
        assert!(own_len < 10_000, "none in what the wallet backs up");
        let seen = |last_debit, reads| AccountRead {
            registry: REG,
            ua: a.g.ua,
            token: T1,
            key_version: 0,
            last_debit,
            reads,
        };
        let all = kept.clone();
        for last in [0, 1] {
            drop_followed_debits(&mut kept, &seen(last, READF)).unwrap();
            assert_eq!(kept, all, "its own debit landed, or none");
        }
        let one = drop_followed_debits(&mut kept, &seen(2, READ1));
        assert_eq!((one, kept.len()), (Err(Refused::Unconfirmed), 5));
        drop_followed_debits(&mut kept, &seen(2, READF)).unwrap();
        assert_eq!(kept, all[2..], "a later debit of that account");
    });
}

/// The group's record at `k`'s version as a reader: signed by two members.
pub(super) fn group_keys(g: &Group, k: &HeldOpeningKey) -> ReaderKeys {
    let (pk, kem) = (k.pk(), k.open_kem_pk());
    let rec = scaas_ua::ua_portable::ScopedKeyRecord {
        scope: k.scope(),
        chain_uid: CU,
        version: k.version(),
        pqz_key: &pk,
        pqz_pop_hash: [7; 32],
        open_kem: &kem,
        valid_until_block: 1000,
    };
    let slots = [0u16, 1].map(|index| Slot::Member {
        index,
        key: &g.m[usize::from(index)].key,
    });
    let p = pqz3k::purpose_pqz_scoped_key();
    let d = digest(&g.ua, &rec);
    let sig = msig_sig(&g.first, &|_| None, &p, &d, None, None, &slots).unwrap();
    ReaderKeys::verified(&ReaderRecord {
        ua: g.ua,
        kind: 0x0120,
        key_data: &g.first,
        record: &rec,
        sig: &encode_member_sigs(&sig.members),
        members: &|id| {
            let m = g.m.iter().find(|m| m.ua == id)?;
            Some((0x0130, m.key.key_data()))
        },
        at: &|_, _| None,
        accepted: Some(&|_, _| true),
        reads: READF,
    })
    .unwrap()
}

/// A migration: proposed only to the group's current version whose key this wallet holds (MOK-0003), shown with its checked amount,
/// the fee apart, and the two words that are the proposer's.
#[test]
fn migration_is_flagged_to_its_cosigners() {
    let a = set();
    let next = a.g.m[0].w.draw_pqz_opening_key(&a.g.ua, 1, &ON_T1).unwrap();
    let (new, to) = (record(&next), group_keys(&a.g, &next));
    let win = hundred(T1);
    let t = DebitTerms {
        beneficiary_ua: [0; 32],
        verifier_fee: 2,
        ..due(0, 0)
    };
    let d = deb(T1, 0, None, &win);
    let before = counters(&a.h);
    let run = |new: &scaas_ua::pqz3k::GroupRecord| {
        a.h.prove_migration(&d, &t, &to, None, 98, Mode::Hash, new)
    };
    let refused = |f: &dyn Fn(&mut scaas_ua::pqz3k::GroupRecord), why: Refused| {
        let mut r = new;
        f(&mut r);
        assert_eq!(run(&r).err(), Some(why));
    };
    refused(&|r| r.open_kem_hash[0] ^= 1, Refused::NotThisHandle);
    refused(&|r| r.pqz_key_hash[0] ^= 1, Refused::NotThisHandle);
    refused(&|r| r.version = 0, Refused::NotThisHandle);
    refused(&|r| r.reads = READ1, Refused::Unconfirmed);
    refused(&|r| r.current = 2, Refused::NotCurrent);
    refused(&|r| r.proof_stored = false, Refused::ProofNotStored);
    let plain = a.h.prove_transfer(&d, &t, &to, None, 98, Mode::Hash);
    assert!(matches!(plain, Err(Refused::Input(_))));
    // the same record, its key drawn in a wallet that is not this one
    let lost = a.g.out.w.draw_pqz_opening_key(&a.g.ua, 1, &ON_T1).unwrap();
    let lacking = (record(&lost), group_keys(&a.g, &lost));
    let x =
        a.h.prove_migration(&d, &t, &lacking.1, None, 98, Mode::Hash, &lacking.0);
    assert_eq!(x.err(), Some(Refused::Wallet(Error::Argument)));
    assert_eq!(counters(&a.h), before, "no key used, nothing sealed");
    // it takes the whole balance, or the notice below is false
    for amount in [90, 97] {
        let x =
            a.h.prove_migration(&d, &t, &to, None, amount, Mode::Hash, &new);
        let rest = Refused::Input("a group's migration takes the whole balance");
        assert_eq!(x.err(), Some(rest), "{amount}");
    }
    let (_, sealed, proved) = counters(&a.h);
    assert_eq!((sealed, proved), (before.1, before.2), "nothing sealed");

    // a later record does not stop it
    let b = run(&scaas_ua::pqz3k::GroupRecord { latest: 2, ..new }).unwrap();
    let action = Action::Transfer {
        to_ua: a.g.ua,
        amount: 98,
        mode: Mode::Hash,
        auditor_ua: None,
    };
    let s = all(&b, 1, 0, t, action);
    let pk = a.h.pk();
    read(&a.g, &[], |g| {
        let c = a.propose(&b, &s, &g);
        let r = DebitRead {
            verifier_fee: 2,
            ..own(&pk, &win, Some(&to), None)
        };
        let p = a.open(&c[0], &g, &r).unwrap();
        let want = DebitProposalShown {
            proposer: a.g.m[0].ua,
            key_version: 0,
            debit: s,
            verifier_ua: VERIFIER,
            relay: None,
            migrates_to: Some(1),
            notices: vec![
                OUTCOMES_NOT_CHECKED_HERE,
                MIGRATION_EMPTIES_ON_WORD,
                NEW_KEY_ON_WORD,
            ],
        };
        assert_eq!(p.shown(), &want);
        a.sign_all(&b, &c, &g, &r);
    });
}

/// MOK-0003, the cosigner of a shield to the group's own UA: on a token with the opening it signs only over its own agreed read of a
/// current version whose proof is stored and after which none is registered, for that group and that token, and has the word it
/// shows. A shield to another UA, or on a token without the opening, is not concerned.
#[test]
fn shield_to_own_record_needs_the_cosigners_read() {
    use scaas_ua::pqz3k::{GroupRecord, GroupShield, SHIELD_KEY_ON_WORD};
    use scaas_ua::wallet::{sign_scaas_member, Expect, OwnShield};
    let g = group(3);
    let good = record(&draw(&g, &ON_T1));
    let of = |f: &dyn Fn(&mut GroupRecord)| {
        let mut r = good;
        f(&mut r);
        GroupShield::of(&r, T1, &TOKEN).err()
    };
    assert_eq!(of(&|_| ()), None, "control");
    assert_eq!(of(&|r| r.reads = READ1), Some(Refused::Unconfirmed));
    assert_eq!(
        of(&|r| r.proof_stored = false),
        Some(Refused::ProofNotStored)
    );
    assert_eq!(of(&|r| r.latest = 1), Some(Refused::LaterRecord));
    assert_eq!(of(&|r| r.current = 1), Some(Refused::NotCurrent));
    assert_eq!(of(&|r| r.kind = 0x0130), Some(Refused::NotThisHandle));
    assert_eq!(of(&|r| r.token[0] ^= 1), Some(Refused::NotThisHandle));
    let shared = |r: &mut GroupRecord| (r.key_class, r.token) = (2, [0; 20]);
    assert_eq!(of(&shared), Some(Refused::NotThisHandle), "its own key");
    let plain = GroupShield::of(&good, T1, &[0; 32]);
    assert_eq!(plain.err(), Some(Refused::NoOpening));

    let read = GroupShield::of(&good, T1, &TOKEN).unwrap();
    assert_eq!(read.notice(), SHIELD_KEY_ON_WORD);
    let hx = |b: &[u8]| format!("0x{}", hex::encode(b));
    let sign = |to: &[u8; 32], token: &[u8; 20], own: Option<OwnShield>| {
        let m = serde_json::json!({"from": hx(&g.ua), "toUA": hx(to), "amount": 5, "batch": 0, "nonce": 1,
            "validUntil": 100, "mode": 0, "relayer": hx(&[0; 20]), "fee": 0, "feeRecipient": hx(&[0; 20])});
        let name = Some("SCaaS PqzToken");
        let td = scaas_typed_data("UAShield", name, token, 22779, &CU, &m).unwrap();
        let expect = Expect::Op {
            op: "UAShield".into(),
            contract: *token,
            chain_id: 22779,
            chain_uid: CU,
            message: m,
            max_fee: "0".into(),
            fee_recipient: None,
            relayer: None,
            now: 1,
            max_window: 1000,
        };
        let key = Counted(&g.m[1].key, AtomicU32::new(0));
        let slot = Slot::Member {
            index: 1,
            key: &key,
        };
        let x = sign_scaas_member(
            &g.first,
            &|_, _| None,
            &|_| None,
            None,
            &slot,
            &td,
            &expect,
            own.as_ref(),
        );
        assert_eq!(x.is_ok(), key.1.load(Ordering::SeqCst) == 1);
        x.err()
    };
    let no = Some(Error::Argument);
    let ours = Some(OwnShield::Opening(read));
    assert_eq!(sign(&g.ua, &T1, ours), None);
    assert_eq!(sign(&g.ua, &T1, None), no, "nothing read");
    assert_eq!(sign(&g.ua, &[0xa2; 20], ours), no, "another token's");
    // a token without the opening, by its own word of an agreed read; `[6]` is `pqzOpening`
    let plain = |chain_uid, token, token_slot0, strict_majority| {
        let read = OwnShield::NoOpening {
            chain_uid,
            token,
            token_slot0,
            strict_majority,
        };
        sign(&g.ua, &T1, Some(read))
    };
    let mut closed = TOKEN;
    closed[6] = 0;
    assert_eq!(plain(CU, T1, closed, true), None);
    assert_eq!(plain(CU, T1, [0; 32], true), None, "not a PQZ token");
    assert_eq!(plain(CU, T1, TOKEN, true), no, "it has the opening");
    assert_eq!(plain(CU, T1, closed, false), no, "one node's word");
    assert_eq!(
        plain(CU, [0xa2; 20], closed, true),
        no,
        "another token's word"
    );
    assert_eq!(plain([1; 32], T1, closed, true), no, "another chain's word");
    assert_eq!(sign(&g.out.ua, &T1, None), None, "not its own");
    let foreign = GroupRecord {
        ua: g.out.ua,
        ..good
    };
    let foreign = GroupShield::of(&foreign, T1, &TOKEN).unwrap();
    let foreign = Some(OwnShield::Opening(foreign));
    assert_eq!(sign(&g.ua, &T1, foreign), no);
    let chain = GroupRecord {
        chain_uid: [1; 32],
        ..good
    };
    let chain = GroupShield::of(&chain, T1, &TOKEN).unwrap();
    assert_eq!(sign(&g.ua, &T1, Some(OwnShield::Opening(chain))), no);
}

#[cfg(feature = "vectors")]
mod vectors {
    use super::super::debit::parsed;
    use super::*;
    use pqz_ffi::fixture::{put_i16, put_i8};
    use pqz_ffi::stmt::{Stmt, H_MEMO_HASH};
    use scaas_ua::facade::pqz::pqz_auth_message;

    const SEED: [u8; 32] = [7; 32];
    /// The set whose operator's seed the test knows: what a dishonest operator can make.
    fn known() -> Set {
        let g = group(3);
        let k = g.m[0]
            .w
            .vectors_draw_pqz_opening_key(&g.ua, 0, &ON_T1, |b| {
                b.copy_from_slice(&SEED);
                Ok(())
            });
        Set {
            h: admitted(k.unwrap()),
            g,
            to: keys_of(BOB, READF),
            aud: keys_of(AUDITOR, READF),
        }
    }
    #[derive(Clone, Copy, PartialEq, Debug)]
    enum Lie {
        None,
        /// `O_t` / `O_a` of another seed, `memoHash` over them.
        Opening(usize),
        /// The word of the statement over other openings than the container's.
        MemoHash,
        /// The container's leg seed, its openings and `memoHash` of another seed than the ciphertexts.
        LegSeed,
        /// One unit of noise beside the leg seed's, in `u`, `v_t` or `v_a`; the openings are made for it.
        E1,
        E2(usize),
        /// Everything in order but the proof.
        Proof,
    }
    fn shift(at: &mut [u8], up: bool) {
        let q = pqz_ffi::stmt::Q;
        let x = u64::from_be_bytes(at[..8].try_into().unwrap());
        let x = (x + if up { 1 } else { q - 1 }) % q;
        at[..8].copy_from_slice(&x.to_be_bytes());
    }

    impl Set {
        /// The control's debit made by an operator that lies: its payload, well formed, the proof valid (but for [`Lie::Proof`]).
        fn forged(&self, honest: &Value, b: &ProvenDebit, lie: Lie) -> Value {
            let d = parsed(b);
            let sk = pqzl::keygen(&SEED).unwrap();
            let words = [BOB, AUDITOR].map(|w| who(w).at(Some(T1), 0));
            let pks: Vec<Box<[u8; PK_BYTES]>> = words
                .iter()
                .map(|h| h.pk().into_boxed_slice().try_into().unwrap())
                .collect();
            let kems = words.each_ref().map(PqzKeyHandle::open_kem_pk);
            let (amount, rest) = (digits(30), digits(107 - 30 - 5));
            let to_ua = self.to.ua();
            let aud_ua = self.aud.ua();
            let mut c = op::enc_split(
                &sk.pk,
                rest,
                &to_ua,
                &pks[0],
                amount,
                Some(&pks[1]),
                &[9; 32],
            )
            .unwrap()
            .unwrap();
            match lie {
                Lie::E1 => {
                    let up = c.leg.e1[0] <= 0;
                    c.leg.e1[0] += if up { 1 } else { -1 };
                    shift(&mut c.leg.u[..], up);
                }
                Lie::E2(i) => {
                    let up = c.leg.e2[i][0] <= 0;
                    c.leg.e2[i][0] += if up { 1 } else { -1 };
                    shift(&mut c.leg.vs[i], up);
                }
                _ => {}
            }
            let party = |i: usize| Party {
                ua: [&to_ua, &aud_ua][i],
                key_version: 0,
                pk: &pks[i],
                kem_pk: &kems[i],
                v: &c.leg.vs[i],
                opening: &[],
            };
            let credit = op::Credit {
                chain_uid: &CU,
                token: &T1,
                u: &c.leg.u,
                to: party(0),
                auditor: Some(party(1)),
            };
            let seal = |seed: [&[u8; 32]; 2]| {
                [(Role::Recipient, 0), (Role::Auditor, 1)]
                    .map(|(role, i)| op::seal(role, &credit, &party(i), seed[i]).unwrap())
            };
            let (good, bad) = (&c.seed_leg, &[8; 32]);
            let openings = seal(match lie {
                Lie::Opening(0) => [bad, good],
                Lie::Opening(_) => [good, bad],
                Lie::LegSeed => [bad, bad],
                _ => [good, good],
            });
            let named = match lie {
                Lie::MemoHash => seal([bad, bad]),
                _ => openings.clone(),
            };
            let mut header = d.header;
            header[H_MEMO_HASH] =
                pqz3k::opening_memo_hash(b.memo(), &b.own_tag(), &named.each_ref().map(|o| &o[..]));
            let stmt = Stmt::Debit(pqz_ffi::stmt::Debit {
                header,
                u: &c.leg.u[..],
                v_t: Some(&c.leg.vs[0]),
                v_a: Some(&c.leg.vs[1]),
                u_f: Some(&c.own.u[..]),
                v_f: &c.own.vs[0],
                ..d.clone()
            })
            .encode()
            .unwrap();
            let mut w = vec![];
            put_i8(&mut w, &sk.s[..]);
            put_i16(&mut w, &sk.e[..]);
            for e in [&c.leg, &c.own] {
                put_i8(&mut w, &e.r[..]);
                put_i16(&mut w, &e.e1[..]);
            }
            for e in [&c.leg.e2[0], &c.own.e2[0], &c.leg.e2[1]] {
                put_i16(&mut w, e);
            }
            w.extend(amount);
            w.extend(rest);
            let mut proof = pqz_ffi::prove(1, &stmt, &w, &[3; 32]).unwrap();
            assert!(
                pqzl::verify_fast(1, &stmt, &proof).unwrap(),
                "{lie:?}: a valid proof"
            );
            if lie == Lie::Proof {
                let at = proof.len() / 2;
                proof[at] ^= 1;
            }
            let hx = |b: &[u8]| Value::from(format!("0x{}", hex::encode(b)));
            let mut v = honest.clone();
            v["message"] = pqz_auth_message(1, &stmt, &proof, b.auditor()).unwrap();
            v["stmt"] = hx(&stmt);
            v["proof"] = hx(&proof);
            v["openings"] = openings.iter().map(|o| hx(o)).collect();
            v["legSeed"] = hx(if lie == Lie::LegSeed { bad } else { good });
            v
        }
    }

    /// MOK-0010 steps 2 to 4 against an operator that lies in one thing, all else consistent and proven: `u`, `v_t`, `v_a` and each
    /// opening are compared apart, the proof is verified, `memoHash` is over the container's openings. The honest twin made
    /// the same way is taken.
    #[test]
    fn cosigner_refuses_each_lie_of_the_operator() {
        let a = known();
        let (win, pk) = (hundred(T1), a.h.pk());
        read(&a.g, &[], |g| {
            let (b, s, c) = a.control(Mode::Hash, &g);
            let honest = a.payload(1, &c[0]);
            let r = own(&pk, &win, Some(&a.to), Some(&a.aud));
            for lie in [
                Lie::None,
                Lie::Opening(0),
                Lie::Opening(1),
                Lie::MemoHash,
                Lie::LegSeed,
                Lie::E1,
                Lie::E2(0),
                Lie::E2(1),
                Lie::Proof,
            ] {
                let c = a.sealed(&a.forged(&honest, &b, lie));
                match a.open(&c, &g, &r) {
                    Ok(p) => assert_eq!((lie, p.shown().debit), (Lie::None, s)),
                    Err(e) => assert!(lie != Lie::None && e == Refused::Proposal, "{lie:?}: {e:?}"),
                }
            }
        });
    }

    /// MOK-0009: at the same secrets, reads and randomness the operator's debit is a single key's, byte for byte.
    #[test]
    fn operator_debit_equals_single_key_debit() {
        use scaas_ua::facade::pqz::Draw;
        let a = known();
        let kem = pqz3k::held_open_kem_seed(&SEED, &a.g.ua, &CU, Some(&T1), 0);
        let single = scope(a.g.ua, CU, Some(T1), 0);
        let single = PqzKeyHandle::vectors_from_secrets(&SEED, &kem, &single).unwrap();
        let (win, t) = (hundred(T1), due(0, 0));
        let d = deb(T1, 0, None, &win);
        let b = [&a.h, &single].map(|h| {
            let draw = Draw::vectors([5; 32], None, Some([6; 16]), None);
            let aud = Some(&a.aud);
            h.vectors_prove_transfer(&d, &t, &a.to, aud, 30, Mode::Hash, &draw, None)
                .unwrap()
        });
        let parts = |b: &ProvenDebit| {
            let public = [b.stmt(), b.proof(), b.memo(), &b.openings().concat()];
            (public.map(<[u8]>::to_vec), b.own_tag())
        };
        assert!(parts(&b[0]) == parts(&b[1]));
    }

    /// An unverified proof of a debit with no hidden leg, and a verification that could not run: never taken for a verified one. The
    /// fault is process-wide: a child process of this test alone.
    #[test]
    fn cosigner_refuses_unverified_proof() {
        const NAME: &str = "handle::propose_debit::vectors::cosigner_refuses_unverified_proof";
        if std::env::var_os("PQZ3K_FAULT_CHILD").is_none() {
            let out = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", NAME, "--test-threads", "1"])
                .env("PQZ3K_FAULT_CHILD", "1")
                .output()
                .unwrap();
            let so = String::from_utf8_lossy(&out.stdout);
            let ok = out.status.success() && so.contains("1 passed");
            assert!(
                ok,
                "the child: {so}\n{}",
                String::from_utf8_lossy(&out.stderr)
            );
            return;
        }
        let a = set();
        let (win, pk) = (hundred(T1), a.h.pk());
        let t = due(0, 0);
        read(&a.g, &[], |g| {
            let d = deb(T1, 0, None, &win);
            let burn = a.h.prove_burn(&d, &t, 12, [0xd0; 32], None).unwrap();
            let action = Action::Burn {
                amount: 12,
                recipient: [0xd0; 32],
                unwrap: None,
            };
            let refresh = a.h.prove_refresh(&d, &t).unwrap();
            let r = own(&pk, &win, None, None);
            for (b, action) in [(burn, action), (refresh, Action::Refresh)] {
                let c = a.propose(&b, &all(&b, 1, 0, t, action), &g);
                let mut v = a.payload(1, &c[0]);
                let mut proof = b.proof().to_vec();
                let at = proof.len() / 2;
                proof[at] ^= 1;
                v["message"] = pqz_auth_message(2, b.stmt(), &proof, b.auditor()).unwrap();
                v["proof"] = format!("0x{}", hex::encode(&proof)).into();
                let bad = a.sealed(&v);
                assert_eq!(a.open(&bad, &g, &r).err(), Some(Refused::Proposal));
                let hook = &pqzl::TEST_FAIL_WORKER;
                hook.store(true, Ordering::Relaxed);
                let x = a.open(&c[0], &g, &r).err();
                hook.store(false, Ordering::Relaxed);
                assert_eq!(x, Some(Refused::Input(pqz3k::NOT_CHECKED)));
                assert!(a.open(&c[0], &g, &r).is_ok(), "control");
            }
        });
    }
}
