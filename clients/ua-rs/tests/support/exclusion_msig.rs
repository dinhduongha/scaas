// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! An exclusion signed by the members of an `msig` that holds `FREEZE` (CTR-GOV-0034, CTR-GOV-0038), the same for both pool
//! families: each file gives its family's `check_exclude` and its command door.
use super::Counted;
use scaas_ua::ua_portable::{
    check_authorization_current, Accepted, MemberSig, MsigMember, MsigStructure, UASig,
};
use scaas_ua::wallet::{
    msig_combine, sign_scaas_member, CheckedExclusion, Error, Expect, NativeKey, Network, Signer,
    Slot, UaKey, Wallet,
};
use scaas_ua::{derive_ua, purpose_tag, Domain, UAError};
use serde_json::{json, Value};

type Word = [u8; 32];

fn no_inner(_: Word) -> Option<Vec<u8>> {
    None
}
fn never(_: Word, _: Option<u64>) -> Option<(Vec<u8>, Word, u64)> {
    None
}
fn ua(k: &UaKey) -> Word {
    derive_ua(k.kind(), &k.key_data(), false).unwrap()
}

/// A 2-of-3 `msig` of a native key, a `0x0108` and a `0x0101` key, and the registry its native member signs in.
struct Three {
    nat: NativeKey,
    a: UaKey,
    b: UaKey,
    kd: Vec<u8>,
    from: Word,
    /// the slots of `nat` and of `a`
    slots: [u16; 2],
    domain: Domain,
}

impl Three {
    fn new(w: &Wallet) -> Self {
        let nat = w.native_key(Network::Evm, 0, None).unwrap();
        let (a, b) = (
            w.ua_key(0x0108, 0, 0).unwrap(),
            w.ua_key(0x0101, 0, 0).unwrap(),
        );
        let mut native = [0u8; 32];
        let address = nat.address().unwrap();
        native[12..].copy_from_slice(&hex::decode(&address[2..]).unwrap());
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
        let slots = [at(&native), at(&ua(&a))];
        let kd = MsigStructure {
            threshold: 2,
            members,
        }
        .key_data();
        Three {
            from: derive_ua(0x0120, &kd, false).unwrap(),
            nat,
            a,
            b,
            kd,
            slots,
            domain: Domain {
                generation: 1,
                chain_id: 22779,
                registry: [0x44; 20],
                chain_uid: [0x22; 32],
            },
        }
    }

    /// The registry's rule over `s` under `purpose` and `digest`.
    fn verdict(&self, s: &UASig, purpose: &str, digest: &Word) -> Result<(), UAError> {
        let known = |id: Word| {
            [&self.a, &self.b]
                .into_iter()
                .find(|k| ua(k) == id)
                .map(|k| (k.kind(), k.key_data()))
        };
        let accepted: &Accepted = &|_, _| true;
        check_authorization_current(
            &self.kd,
            &self.from,
            &purpose_tag(purpose).unwrap(),
            digest,
            &s.signature,
            &s.members,
            &self.domain,
            &known,
            &never,
            Some(accepted),
        )
    }
}

/// The `msig` signs the exclusion `check` makes `from` it, slot by slot, and the registry's rule takes the combined signature
/// under `PURPOSE_METATX` over the digest. Refused, no key asked: an exclusion from another id, a disabled slot, and the
/// struct on the generic member route under the check `expect` of it.
pub fn members_sign(
    w: &Wallet,
    check: impl Fn(&Word) -> CheckedExclusion,
    expect: impl Fn(&Word) -> Expect,
) {
    let g = Three::new(w);
    let (kd, domain) = (&g.kd, &g.domain);
    let (cn, ca) = (Counted::new(&g.nat), Counted::new(&g.a));
    let slot = |i: usize| Slot::Member {
        index: g.slots[i],
        key: [&cn as &dyn Signer, &ca][i],
    };
    let sign = |x: &CheckedExclusion, i: usize| -> scaas_ua::wallet::Result<MemberSig> {
        x.sign_slot(kd, &never, &no_inner, Some(domain), &slot(i))
    };

    // refused before a key is asked
    let other = check(&[0x5a; 32]);
    for i in [0, 1] {
        assert_eq!(sign(&other, i).err(), Some(Error::Argument), "another id");
    }
    let x = check(&g.from);
    let off = |_: Word, _: Option<u64>| Some((kd.clone(), [0; 32], 1));
    let e = x.sign_slot(kd, &off, &no_inner, Some(domain), &slot(1));
    assert_eq!(e.err(), Some(Error::Argument), "a disabled slot");
    let e = x.sign_slot(kd, &never, &no_inner, None, &slot(0));
    assert_eq!(e.err(), Some(Error::Argument), "a native slot, no domain");
    let e = sign_scaas_member(
        kd,
        &never,
        &no_inner,
        Some(domain),
        &slot(1),
        x.typed_data(),
        &expect(&g.from),
        None,
    );
    assert_eq!(e.err(), Some(Error::Argument), "the generic member route");
    assert_eq!((cn.count(), ca.count()), (0, 0), "no key asked");

    // each member apart, in the wrong order
    let (n, d) = (sign(&x, 0).unwrap(), sign(&x, 1).unwrap());
    assert_eq!((cn.count(), ca.count()), (1, 1));
    let short = msig_combine(kd, &never, std::slice::from_ref(&d)).err();
    assert_eq!(short, Some(Error::Ua(UAError::Pop)), "below the threshold");
    let s = msig_combine(kd, &never, &[d, n]).unwrap();
    assert!(s.key_data.is_empty() && s.signature.is_empty());
    assert_eq!(x.digest(), x.typed_data().digest().unwrap());
    assert_eq!(
        g.verdict(&s, "metatx", &x.digest()),
        Ok(()),
        "the registry's rule"
    );
    let no = Err(UAError::Unauthorized);
    assert_eq!(g.verdict(&s, "trade", &x.digest()), no, "another purpose");
    assert_eq!(
        g.verdict(&s, "metatx", &other.digest()),
        no,
        "another digest"
    );
}

/// The same through `poolSignExclude` with `by` (`call`: the command over its JSON and signers), over the command's fields
/// `body` makes `from` an id: each slot's `{member}`, combined, passes the registry's rule over `check`'s digest. Refused, no
/// key asked: another id, a disabled slot, a native slot with no registry or one of another chain than the exclusion's, a
/// `by` that names no slot, and, without `by`, a single key for the `msig`.
pub fn members_sign_by_command(
    w: &Wallet,
    body: impl Fn(&Word) -> Value,
    check: impl Fn(&Word) -> CheckedExclusion,
    call: impl Fn(&[u8], &[&dyn Signer]) -> scaas_ua::wallet::Result<String>,
) {
    let g = Three::new(w);
    let hx = |b: &[u8]| format!("0x{}", hex::encode(b));
    // the member signature's domain is the registry's on the exclusion's own chain
    let chain = body(&g.from)["chainUid"].clone();
    let g = Three {
        domain: Domain {
            chain_uid: hex::decode(&chain.as_str().unwrap()[2..])
                .unwrap()
                .try_into()
                .unwrap(),
            ..g.domain
        },
        ..g
    };
    let (cn, ca) = (Counted::new(&g.nat), Counted::new(&g.a));
    let registry = json!({"generation": 1, "chainId": 22779, "registry": hx(&g.domain.registry), "chainUid": chain});
    let slot = |i: usize| {
        json!({"msig": {"first": hx(&g.kd), "structures": [], "inner": [],
            "slot": {"index": g.slots[i], "signer": i}, "registry": registry}})
    };
    let run = |id: &Word, by: Option<Value>| {
        let mut b = body(id);
        if let Some(by) = by {
            b["by"] = by;
        }
        call(b.to_string().as_bytes(), &[&cn, &ca])
    };
    let refused = |what: &str, id: &Word, by: Option<Value>| {
        assert_eq!(run(id, by).err(), Some(Error::Argument), "door: {what}");
        assert_eq!((cn.count(), ca.count()), (0, 0), "door: {what}, no key");
    };
    for i in [0, 1] {
        refused("another id", &[0x5a; 32], Some(slot(i)));
    }
    let mut off = slot(1);
    off["msig"]["structures"] = json!([{"id": hx(&g.from), "version": null, "keyData": hx(&g.kd),
        "enabled": hx(&[0; 32]), "tag": 1}]);
    refused("a disabled slot", &g.from, Some(off));
    let mut bare = slot(0);
    bare["msig"]["registry"] = Value::Null;
    refused("a native slot, no registry", &g.from, Some(bare));
    for i in [0, 1] {
        let mut far = slot(i);
        far["msig"]["registry"]["chainUid"] = json!(hx(&[0x23; 32]));
        refused("a registry of another chain", &g.from, Some(far));
    }
    refused("no slot named", &g.from, Some(json!({})));
    refused("a single key for the msig", &g.from, None);

    let member = |i: usize| {
        let v: Value = serde_json::from_str(&run(&g.from, Some(slot(i))).unwrap()).unwrap();
        let m = &v["member"];
        assert_eq!(m["index"], g.slots[i], "door: the slot");
        MemberSig {
            index: g.slots[i],
            members: vec![],
            sig: hex::decode(&m["sig"].as_str().unwrap()[2..]).unwrap(),
        }
    };
    let s = msig_combine(&g.kd, &never, &[member(1), member(0)]).unwrap();
    assert_eq!((cn.count(), ca.count()), (1, 1));
    assert_eq!(
        g.verdict(&s, "metatx", &check(&g.from).digest()),
        Ok(()),
        "door: the registry's rule"
    );
}
