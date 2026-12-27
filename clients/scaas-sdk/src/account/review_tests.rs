// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The registration built unsigned, reviewed, then signed (ZAP-0077's two registration rows; Zether pool L4 Task 10, slice A)
//! on the fake chain, quoted by the SCaaS reference gas table. UNAUDITED.
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::expect_used,
    clippy::panic
)]
#[allow(clippy::duplicate_mod)]
#[path = "../../tests/common/fake_chain.rs"]
mod fake_chain;

use super::*;
use crate::account::RegisterAttrs;
use crate::vault::{ImportWords, MemoryStore};
use crate::{ChainProfile, EndpointConfig, Family, Finality, Limits, RuntimeChoice, SdkConfig};
use fake_chain::{fake, keccak_hex, serve, Fake, CHAIN_ID};
#[cfg(all(feature = "zether-anon", feature = "pqz"))]
use scaas_ua::ua_portable::check_payment_kem_record;
use scaas_ua::wallet::SecretBytes;
use zeroize::Zeroizing;

const WORDS: &str = "bench hurt jump file august wise shallow faculty impulse spring exact slush thunder author capable act festival slice deposit sauce coconut afford frown better";
const PASS: &str = "river-otter-7 ünï";
const REGISTRY: &str = "0x5ca00000000000000000000000000000000000a1";
const ED25519: u16 = 0x0102;
#[cfg(all(feature = "zether-anon", feature = "pqz"))]
const NO_MEMBERS: &scaas_ua::ua_portable::Members<'_> = &|_| None;

fn sec(s: &str) -> Arc<SecretBytes> {
    Arc::new(SecretBytes::from_zeroizing(Zeroizing::new(s.as_bytes().to_vec())).unwrap())
}

struct T {
    sdk: Arc<Sdk>,
    chain: Fake,
    seed: String,
    /// what `sdk` was opened with, for a restart
    #[cfg_attr(not(all(feature = "zether-anon", feature = "pqz")), allow(dead_code))]
    cfg: SdkConfig,
}

fn word(n: u64) -> String {
    format!("0x{n:064x}")
}

impl T {
    /// The answer of the registry's view `sig`, whatever its arguments, in place of the one before.
    fn answers(&self, sig: &str, out: String) {
        let sel = keccak_hex(sig.as_bytes())[..10].to_string();
        let mut c = self.chain.lock().unwrap();
        c.answers.retain(|(_, d, _)| *d != sel);
        c.answers.push((REGISTRY.into(), sel, out));
    }
    fn req(&self, kind: u16, payment_kem: PaymentKemAttrs) -> Register {
        Register {
            key: KeyRef::Ua {
                seed: self.seed.clone(),
                kind,
                account: 0,
                index: 0,
            },
            chain: "local".into(),
            attrs: RegisterAttrs {
                payment_kem,
                ..Default::default()
            },
            payer: KeyRef::Native {
                seed: self.seed.clone(),
                network: "evm".into(),
                index: 0,
            },
        }
    }
    fn requests(&self) -> usize {
        self.chain.lock().unwrap().requests.len()
    }
}

/// An unregistered seed on a chain of `block` gas limit whose registry lists both payment KEM families.
async fn setup(block: u64, limits: Limits) -> T {
    setup_on(block, limits, None).await
}

/// [`setup`] on a chain profile of the L1 fee model `l1_fee`.
async fn setup_on(block: u64, limits: Limits, l1_fee: Option<crate::L1Fee>) -> T {
    setup_rpcs(block, limits, l1_fee, vec![]).await
}

/// [`setup_on`] with the endpoints `more` after its own.
async fn setup_rpcs(
    block: u64,
    limits: Limits,
    l1_fee: Option<crate::L1Fee>,
    more: Vec<String>,
) -> T {
    setup_with(block, limits, l1_fee, more, |_| {}).await
}

/// [`setup_rpcs`] with its configuration changed by `edit`.
async fn setup_with(
    block: u64,
    limits: Limits,
    l1_fee: Option<crate::L1Fee>,
    more: Vec<String>,
    edit: impl FnOnce(&mut SdkConfig),
) -> T {
    // a `vectors` build makes no key handle before the test marker is taken
    #[cfg(feature = "vectors")]
    scaas_ua::facade::vectors_unlock(scaas_ua::facade::TestOnly);
    let chain = fake();
    chain.lock().unwrap().block_gas_limit = block;
    let url = serve(chain.clone()).await;
    let uid = fake_chain::uid_of(&chain.lock().unwrap().genesis);
    let mut cfg = SdkConfig {
        chain_profiles: vec![ChainProfile {
            key: "local".into(),
            family: Family::Evm,
            chain_id: Some(CHAIN_ID),
            chain_uid: uid,
            rpc: std::iter::once(url)
                .chain(more)
                .map(|url| EndpointConfig {
                    url,
                    class: scaas_rpc::Class::Named,
                    label: None,
                    auth: None,
                })
                .collect(),
            rpc_policy: scaas_rpc::Policy::Failover,
            gateways: vec![],
            registry: Some(REGISTRY.into()),
            factory: None,
            router: None,
            finality: Finality::Finalized,
            tx_gas_cap: Some(1 << 24),
            tokens: vec![],
            gas: Default::default(),
            max_valid_secs: None,
            verifiers: vec![],
            verifier_policy: scaas_rpc::Policy::Failover,
            #[cfg(feature = "pqz")]
            pqz_signers: vec![],
            gas_opt_in: vec![crate::op::gas::REFERENCE.into()],
            dexes: vec![],
            wrappers: vec![],
            l1_fee,
            pinned_reads: true,
            #[cfg(feature = "zether-anon")]
            zether_pool: None,
            disabled_kinds: vec![],
            family_params: None,
        }],
        store: MemoryStore::new(),
        authenticator: None,
        rp_id: None,
        runtime: RuntimeChoice::Adopt(tokio::runtime::Handle::current()),
        limits,
        clock: None,
        gas_tables: vec![],
    };
    edit(&mut cfg);
    let sdk = Sdk::open(cfg.clone()).await.unwrap();
    let seed = sdk
        .vault()
        .import_words(ImportWords {
            label: "main".into(),
            words: sec(WORDS),
            vault_passphrase: sec(PASS),
        })
        .await
        .unwrap()
        .id;
    let t = T {
        sdk,
        chain,
        seed,
        cfg,
    };
    t.answers("isRegistered(bytes32)", word(0));
    t.answers("paymentKemFamilies()", word(0b110));
    // `(KemKey, bytes32, bytes)`: no record of any version
    t.answers("paymentKemAt(bytes32,uint8,uint64)", no_record());
    t
}

/// `paymentKemAt`'s answer without a record: the key's offset, no hash, the signature's offset, then `(0, "", 0)` and `""`.
fn no_record() -> String {
    payment_record(0)
}

/// The same of a record whose key's scheme is `scheme`, its bytes left empty.
fn payment_record(scheme: u64) -> String {
    let w = [96, 0, 224, scheme, 96, 0, 0, 0];
    w.iter().fold("0x".into(), |s, n| format!("{s}{n:064x}"))
}

const BIG: u64 = 200_000_000;

fn both() -> PaymentKemAttrs {
    PaymentKemAttrs {
        zether_pool: cfg!(feature = "zether-anon"),
        pqz_pool: cfg!(feature = "pqz"),
    }
}

#[cfg(all(feature = "zether-anon", feature = "pqz"))]
fn row<'a>(r: &'a [ReviewField], name: &str) -> &'a str {
    let f = r.iter().find(|f| f.name == name);
    &f.unwrap_or_else(|| {
        panic!(
            "no row {name}: {:?}",
            r.iter().map(|f| &f.name).collect::<Vec<_>>()
        )
    })
    .value
}

/// `payment_kem_attrs`' families, each with its record's signature as the write carries it, verified as the registry does.
#[cfg(all(feature = "zether-anon", feature = "pqz"))]
fn records(t: &T, w: &RegistryWrite, kind: u16) -> Vec<u64> {
    let r = w.review();
    let k = t.sdk.open_seed(&t.seed).unwrap();
    let key = k.wallet.ua_key(kind, 0, 0).unwrap();
    let ua = key.ua().unwrap();
    let mut out = vec![];
    for i in 0..2 {
        let at = match w.entry().as_str() {
            "setPaymentKemKey" if i == 0 => "args".to_string(),
            _ => format!("args.attrs.paymentKems[{i}]"),
        };
        let Some(f) = r.iter().find(|f| f.name == format!("{at}.family")) else {
            continue;
        };
        let family: u8 = f.value.parse().unwrap();
        assert_eq!(row(&r, &format!("{at}.version")), "1");
        let kem = k.wallet.payment_kem_key(ua, family, 1).unwrap().kem_pk();
        let sig = unhex(row(&r, &format!("{at}.sig.signature"))).unwrap();
        check_payment_kem_record(
            kind,
            &key.key_data(),
            &ua,
            family,
            1,
            &kem,
            &sig,
            NO_MEMBERS,
        )
        .unwrap_or_else(|e| panic!("family {family}: {e:?}"));
        out.push(family.into());
    }
    out
}

/// ZAP-0077: the review builds and quotes, signs nothing and sends nothing; the signing reads nothing from the chain and
/// changes no byte outside the signatures; the default carries both families' version 1.
#[cfg(all(feature = "zether-anon", feature = "pqz"))]
#[tokio::test(flavor = "multi_thread")]
async fn review_register_signs_and_sends_nothing() {
    let t = setup(BIG, Limits::default()).await;
    let acc = t.sdk.account();
    let v = acc
        .review_register(t.req(ED25519, Default::default()))
        .await
        .unwrap();
    let ws = v.writes();
    assert_eq!(ws.len(), 1);
    assert_eq!((ws[0].entry.as_str(), ws[0].signatures), ("register", 3));
    let r = &ws[0].review;
    for f in [
        "args.pop",
        "args.attrs.paymentKems[0].sig.signature",
        "args.attrs.paymentKems[1].sig.signature",
    ] {
        assert_eq!(row(r, f), "0x", "{f}: a signature in the review");
    }
    assert!(ws[0].gas.gas.is_some() && ws[0].gas.regular_gas.is_some());
    assert_eq!(
        r.iter()
            .filter(|f| f.name.starts_with("kemPkHash.family"))
            .count(),
        2
    );
    assert!(v.families_left_out().is_empty());
    assert!(t.chain.lock().unwrap().sent.is_empty());
    let asked = t.requests();
    let signed = acc.prepare_register(v.clone()).await.unwrap();
    assert_eq!(t.requests(), asked, "the signing read the chain");
    assert_eq!(records(&t, &signed[0], ED25519), [1, 2]);
    // every other row as reviewed
    let sig = |n: &str| n == "args.pop" || n.ends_with(".sig.signature");
    let rest = |r: &[ReviewField]| -> Vec<(String, String)> {
        r.iter()
            .filter(|f| !sig(&f.name) && !f.name.starts_with("kemPkHash.family"))
            .map(|f| (f.name.clone(), f.value.clone()))
            .collect()
    };
    assert_eq!(rest(&signed[0].review()), rest(r));
    assert!(row(&signed[0].review(), "args.pop").len() > 2);
    // signed once; a value of another SDK
    let again = acc.prepare_register(v).await.expect_err("signed once");
    assert_eq!(again.code(), "PreparedUnknown");
    let other = setup(BIG, Limits::default()).await;
    let theirs = other
        .sdk
        .account()
        .review_register(other.req(ED25519, Default::default()))
        .await
        .unwrap();
    let foreign = acc.prepare_register(theirs.clone()).await.unwrap_err();
    assert_eq!(foreign.code(), "PreparedUnknown");
    let own = other.sdk.account().prepare_register(theirs).await;
    assert!(own.is_ok(), "used up by the other SDK's refusal: {own:?}");
}

/// A family the registry does not list is left out and named; none listed or both switched off: no entry, one signature; a
/// registry without the view: `RegistryReleaseUnsupported`, unless no family is asked for.
#[cfg(all(feature = "zether-anon", feature = "pqz"))]
#[tokio::test(flavor = "multi_thread")]
async fn review_register_names_an_unlisted_family_left_out() {
    let t = setup(BIG, Limits::default()).await;
    let acc = t.sdk.account();
    for (bits, left, signatures) in [(0b010, vec![2], 2), (0b100, vec![1], 2), (0, vec![1, 2], 1)] {
        t.answers("paymentKemFamilies()", word(bits));
        let v = acc
            .review_register(t.req(ED25519, Default::default()))
            .await
            .unwrap();
        assert_eq!(v.families_left_out(), left);
        assert_eq!(v.writes()[0].signatures, signatures);
    }
    let sel = keccak_hex(b"paymentKemFamilies()")[..10].to_string();
    t.chain
        .lock()
        .unwrap()
        .answers
        .retain(|(_, d, _)| *d != sel);
    let e = acc
        .review_register(t.req(ED25519, Default::default()))
        .await
        .unwrap_err();
    assert_eq!(e.code(), "RegistryReleaseUnsupported");
    let v = acc
        .review_register(t.req(ED25519, PaymentKemAttrs::NONE))
        .await
        .unwrap();
    assert_eq!(v.writes()[0].signatures, 1);
}

/// ZAP-0054's auto-split: where the one transaction is above a cap the entries go out, each `setPaymentKemKey` with its own
/// signature, the same UA state; a restart takes the kept signatures as they are and asks for none again; each write is
/// addressed to the registration's target.
#[cfg(all(feature = "zether-anon", feature = "pqz"))]
#[tokio::test(flavor = "multi_thread")]
async fn split_entries_signed_once_and_kept() {
    let whole = setup(BIG, Limits::default()).await;
    let one = whole
        .sdk
        .account()
        .review_register(whole.req(ED25519, Default::default()))
        .await
        .unwrap();
    let above = one.writes()[0].gas.gas.unwrap() - 1;
    let limits = || Limits {
        max_gas: Some(above),
        ..Limits::default()
    };
    let t = setup(BIG, limits()).await;
    let acc = t.sdk.account();
    let req = || t.req(ED25519, Default::default());
    let v = acc.review_register(req()).await.unwrap();
    let shape = |v: &UnsignedRegistration| -> Vec<(String, u32)> {
        v.writes()
            .into_iter()
            .map(|w| (w.entry, w.signatures))
            .collect()
    };
    let e = |s: &str, n| (s.to_string(), n);
    assert_eq!(
        shape(&v),
        [
            e("register", 1),
            e("setPaymentKemKey", 1),
            e("setPaymentKemKey", 1)
        ]
    );
    let first = acc.prepare_register(v).await.unwrap();
    assert_eq!(records(&t, &first[1], ED25519), [1]);
    assert_eq!(records(&t, &first[2], ED25519), [2]);
    assert!(first.iter().all(|w| w.to == first[0].to));
    // stopped before any landed: the PoP alone is made again, the entries' bytes as they were
    let v = acc.review_register(req()).await.unwrap();
    assert_eq!(
        shape(&v),
        [
            e("register", 1),
            e("setPaymentKemKey", 0),
            e("setPaymentKemKey", 0)
        ]
    );
    // the key each write publishes is shown by its family, its signature kept too
    for (i, w) in v.writes().iter().enumerate().skip(1) {
        let name = format!("kemPkHash.family{i}");
        assert_eq!(row(&w.review, "args.family"), i.to_string());
        assert_eq!(unhex(row(&w.review, &name)).unwrap().len(), 32);
    }
    let again = acc.prepare_register(v).await.unwrap();
    for i in 1..3 {
        assert_eq!(
            again[i].calldata, first[i].calldata,
            "a kept entry signed again"
        );
    }
    // registered since: the entries alone, no signature, and no PoP
    t.answers("isRegistered(bytes32)", word(1));
    let v = acc.review_register(req()).await.unwrap();
    assert_eq!(
        shape(&v),
        [e("setPaymentKemKey", 0), e("setPaymentKemKey", 0)]
    );
    let left = acc.prepare_register(v).await.unwrap();
    assert_eq!(left[0].calldata, first[1].calldata);
    // a step that fits in no split
    let t = setup(
        BIG,
        Limits {
            max_gas: Some(100_000),
            ..Limits::default()
        },
    )
    .await;
    let r = t
        .sdk
        .account()
        .review_register(t.req(ED25519, both()))
        .await;
    assert_eq!(r.unwrap_err().code(), "GasAboveTxCap");
}

/// A registered UA that misses only a record signs that record by its own signature and makes no PoP; a Zether UA publishes
/// its key by its Schnorr, at registration too.
#[cfg(all(feature = "zether-anon", feature = "pqz"))]
#[tokio::test(flavor = "multi_thread")]
async fn a_payment_only_value_signs_one_record_and_no_pop() {
    use crate::confidential::ZETHER_KIND;
    let t = setup(BIG, Limits::default()).await;
    let acc = t.sdk.account();
    t.answers("isRegistered(bytes32)", word(1));
    let zether = PaymentKemAttrs {
        zether_pool: true,
        pqz_pool: false,
    };
    let v = acc.review_register(t.req(ED25519, zether)).await.unwrap();
    let ws = v.writes();
    assert_eq!(ws.len(), 1);
    assert_eq!(
        (ws[0].entry.as_str(), ws[0].signatures),
        ("setPaymentKemKey", 1)
    );
    let w = acc.prepare_register(v).await.unwrap();
    assert_eq!(records(&t, &w[0], ED25519), [1]);
    // published already: nothing to do
    t.answers("paymentKemAt(bytes32,uint8,uint64)", payment_record(1));
    let v = acc.review_register(t.req(ED25519, zether)).await.unwrap();
    assert!(v.writes().is_empty());
    assert!(acc.prepare_register(v).await.unwrap().is_empty());
    // the Zether UA
    let t = setup(BIG, Limits::default()).await;
    let acc = t.sdk.account();
    let v = acc
        .review_register(t.req(ZETHER_KIND, zether))
        .await
        .unwrap();
    assert_eq!(v.writes()[0].signatures, 2);
    let w = acc.prepare_register(v).await.unwrap();
    let k = t.sdk.open_seed(&t.seed).unwrap();
    let z = k
        .wallet
        .zether_key(60, 0, scaas_ua::facade::zether::USE_CONF)
        .unwrap();
    let kem = k.wallet.payment_kem_key(z.ua(), 1, 1).unwrap().kem_pk();
    let sig = unhex(row(
        &w[0].review(),
        "args.attrs.paymentKems[0].sig.signature",
    ))
    .unwrap();
    check_payment_kem_record(ZETHER_KIND, &z.y(), &z.ua(), 1, 1, &kem, &sig, NO_MEMBERS).unwrap();
}

/// A family left on whose pool's signer this build lacks is `FeatureMissing` with nothing asked of the chain, never left out.
#[cfg(not(all(feature = "zether-anon", feature = "pqz")))]
#[tokio::test(flavor = "multi_thread")]
async fn registration_without_a_pool_signer_refused() {
    let t = setup(BIG, Limits::default()).await;
    let acc = t.sdk.account();
    let asked = t.requests();
    let e = acc
        .review_register(t.req(ED25519, Default::default()))
        .await
        .unwrap_err();
    assert_eq!(e.code(), "FeatureMissing");
    assert_eq!(t.requests(), asked);
    let v = acc.review_register(t.req(ED25519, both())).await.unwrap();
    acc.prepare_register(v).await.unwrap();
}

#[cfg(all(feature = "zether-anon", feature = "pqz"))]
#[path = "review_sends_tests.rs"]
mod sends;
