// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! An exclusion signed by the members of an `msig` that holds `FREEZE` (CTR-GOV-0034, CTR-GOV-0038), the same for both pool
//! families: each file gives its family's `check_exclude`.
use super::Counted;
use scaas_ua::ua_portable::{
    check_authorization_current, Accepted, MemberSig, MsigMember, MsigStructure,
};
use scaas_ua::wallet::{
    msig_combine, sign_scaas_member, CheckedExclusion, Error, Expect, Network, Slot, Wallet,
};
use scaas_ua::{derive_ua, purpose_tag, Domain, UAError};

type Word = [u8; 32];

fn no_inner(_: Word) -> Option<Vec<u8>> {
    None
}

/// A 2-of-3 `msig` of a native key, a `0x0108` and a `0x0101` key signs the exclusion `check` makes `from` it, slot by slot,
/// and the registry's rule takes the combined signature under `PURPOSE_METATX` over the digest. Refused, no key asked: an
/// exclusion from another id, a disabled slot, and the struct on the generic member route under the check `expect` of it.
pub fn members_sign(
    w: &Wallet,
    check: impl Fn(&Word) -> CheckedExclusion,
    expect: impl Fn(&Word) -> Expect,
) {
    let nat = w.native_key(Network::Evm, 0, None).unwrap();
    let (a, b) = (
        w.ua_key(0x0108, 0, 0).unwrap(),
        w.ua_key(0x0101, 0, 0).unwrap(),
    );
    let mut native = [0u8; 32];
    let address = nat.address().unwrap();
    native[12..].copy_from_slice(&hex::decode(&address[2..]).unwrap());
    let ua = |k: &scaas_ua::wallet::UaKey| derive_ua(k.kind(), &k.key_data(), false).unwrap();
    let ids = [(0x0001, native), (0x0108, ua(&a)), (0x0101, ua(&b))];
    let mut members: Vec<MsigMember> = ids
        .iter()
        .map(|&(kind, id)| MsigMember {
            kind,
            id,
            weight: 1,
        })
        .collect();
    members.sort_by_key(|m| m.id);
    let at = |id: &Word| members.iter().position(|m| m.id == *id).unwrap() as u16;
    let kd = MsigStructure {
        threshold: 2,
        members: members.clone(),
    }
    .key_data();
    let from = derive_ua(0x0120, &kd, false).unwrap();
    let domain = Domain {
        generation: 1,
        chain_id: 22779,
        registry: [0x44; 20],
        chain_uid: [0x22; 32],
    };
    let (cn, ca) = (Counted::new(&nat), Counted::new(&a));
    let slot = |i: usize| match i {
        0 => Slot::Member {
            index: at(&native),
            key: &cn,
        },
        _ => Slot::Member {
            index: at(&ua(&a)),
            key: &ca,
        },
    };
    let never = |_: Word, _: Option<u64>| None;
    let sign = |x: &CheckedExclusion, i: usize| -> scaas_ua::wallet::Result<MemberSig> {
        x.sign_slot(&kd, &never, &no_inner, Some(&domain), &slot(i))
    };

    // refused before a key is asked
    let other = check(&[0x5a; 32]);
    for i in [0, 1] {
        assert_eq!(sign(&other, i).err(), Some(Error::Argument), "another id");
    }
    let x = check(&from);
    let off = |_: Word, _: Option<u64>| Some((kd.clone(), [0; 32], 1));
    let e = x.sign_slot(&kd, &off, &no_inner, Some(&domain), &slot(1));
    assert_eq!(e.err(), Some(Error::Argument), "a disabled slot");
    let e = x.sign_slot(&kd, &never, &no_inner, None, &slot(0));
    assert_eq!(e.err(), Some(Error::Argument), "a native slot, no domain");
    let e = sign_scaas_member(
        &kd,
        &never,
        &no_inner,
        Some(&domain),
        &slot(1),
        x.typed_data(),
        &expect(&from),
        None,
    );
    assert_eq!(e.err(), Some(Error::Argument), "the generic member route");
    assert_eq!((cn.count(), ca.count()), (0, 0), "no key asked");

    // each member apart, in the wrong order
    let (n, d) = (sign(&x, 0).unwrap(), sign(&x, 1).unwrap());
    assert_eq!((cn.count(), ca.count()), (1, 1));
    let short = msig_combine(&kd, &never, std::slice::from_ref(&d)).err();
    assert_eq!(short, Some(Error::Ua(UAError::Pop)), "below the threshold");
    let s = msig_combine(&kd, &never, &[d, n]).unwrap();
    assert!(s.key_data.is_empty() && s.signature.is_empty());
    let known = |id: Word| {
        [&a, &b]
            .into_iter()
            .find(|k| ua(k) == id)
            .map(|k| (k.kind(), k.key_data()))
    };
    let accepted: &Accepted = &|_, _| true;
    let verdict = |purpose: &str, digest: &Word| {
        let p = purpose_tag(purpose).unwrap();
        check_authorization_current(
            &kd,
            &from,
            &p,
            digest,
            &s.signature,
            &s.members,
            &domain,
            &known,
            &never,
            Some(accepted),
        )
    };
    assert_eq!(x.digest(), x.typed_data().digest().unwrap());
    assert_eq!(
        verdict("metatx", &x.digest()),
        Ok(()),
        "the registry's rule"
    );
    let no = Err(UAError::Unauthorized);
    assert_eq!(verdict("trade", &x.digest()), no, "another purpose");
    assert_eq!(verdict("metatx", &other.digest()), no, "another digest");
}
