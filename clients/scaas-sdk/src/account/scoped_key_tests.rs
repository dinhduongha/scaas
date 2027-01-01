// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! A scoped PQZ key registered (PQP-0143 point 7): reviewed, proved once, signed, given to the caller write by write. The registry
//! here checks the record's signature and the proof's hash, as a job-API client's posts reach it. UNAUDITED.
use super::*;
use crate::account::{
    PqzScopedKeyRegistration, PqzScopedKeyReview, RegisterPqzScopedKey, RegistryJob, ScopedKeyStage,
};
use crate::confidential::AcceptPqzTokenKeyExposure;
use crate::op::{MsigSlot, SubmitPath};
use scaas_ua::ua_portable::{check_pqz_scoped_key_record_current, ScopedKeyRecord};
use std::sync::atomic::Ordering::SeqCst;

type W = [u8; 32];
const TOKEN: &str = "0x7000000000000000000000000000000000000007";
const UNTIL: u64 = 900;
const PQZ_KIND: u16 = MLDSA65;

/// `slot0` of a token: `OFFCHAIN`, its own key where `own`, its sealed opening where `opening`.
fn slot0(own: bool, opening: bool) -> String {
    let mut w = [0u8; 32];
    for (label, on) in [
        ("pqzVerifyMode", true),
        ("pqzOwnKey", own),
        ("pqzOpening", opening),
    ] {
        w[31 - crate::confidential::verdict::slot_of(label).1] = on.into();
    }
    hex(&w)
}

fn token_reads(t: &T, own: bool, opening: bool) {
    let at = crate::confidential::verdict::slot_of("pqzVerifyMode").0;
    let mut c = t.chain.lock().unwrap();
    c.storage
        .insert((TOKEN.into(), hex(&at)), slot0(own, opening));
}

fn asked(t: &T, token: Option<&str>) -> RegisterPqzScopedKey {
    RegisterPqzScopedKey {
        signer: KeyRef::Ua {
            seed: t.seed.clone(),
            kind: PQZ_KIND,
            account: 0,
            index: 0,
        },
        chain: "local".into(),
        token: token.map(str::to_owned),
        valid_until_block: UNTIL,
        path: None,
        accept_token_key_exposure: None,
    }
}

fn accept(t: &T, token: &str) -> Option<AcceptPqzTokenKeyExposure> {
    Some(AcceptPqzTokenKeyExposure {
        chain_uid: t.cfg.chain_profiles[0].chain_uid.clone(),
        token: token.into(),
    })
}

/// The registry's views of every scoped version: no record. Newer answers go before these.
async fn registry() -> T {
    let t = setup(BIG, Limits::default()).await;
    t.answers("pqzScopedKeyLatest(bytes32,address)", word(0));
    let none = format!("0x{}", "0".repeat(192));
    t.answers("pqzScopedKeyAt(bytes32,address,uint64)", none);
    t.answers("pqzScopedPopOf(bytes32,address,uint64)", bytes(&[]));
    // every record is refused by its signature alone, unless `refuse` names another reason
    t.chain.lock().unwrap().on_rpc = Some(Arc::new(|_, q| refused(q, None)));
    t
}

/// The registry's answer to an `eth_call` of `setPqzScopedKey`: `why`, else that the signature is not the UA's.
fn refused(q: &Value, why: Option<&str>) -> Option<Value> {
    let data = q["params"][0]["input"].as_str()?;
    let set = "setPqzScopedKey(bytes32,address,uint64,bytes,bytes32,(uint8,bytes,bytes32),uint64,(bytes,bytes,(uint16,(uint16,bytes)[],bytes)[]))";
    if q["method"] != "eth_call" || !data.starts_with(&select(set)) {
        return None;
    }
    let unsigned = format!("{}{}", select("UAUnauthorized(bytes32)"), &data[10..74]);
    Some(reverted(&why.map_or(unsigned, |w| {
        format!("{}{}", select(w), &data[10..74])
    })))
}

/// A `bytes` a view returns.
fn bytes(b: &[u8]) -> String {
    let pad = vec![0u8; b.len().next_multiple_of(32) - b.len()];
    format!(
        "0x{:064x}{:064x}{}{}",
        32,
        b.len(),
        &hex(b)[2..],
        &hex(&pad)[2..]
    )
}

/// What a job-API client posted lands in the registry: checked as the registry checks it, then its record's views answer it, at the
/// head alone until `last`.
fn lands(t: &T, job: &RegistryJob, last: bool) {
    let a: Value = serde_json::from_str(&job.args).unwrap();
    let of = |k: &str| unhex(a[k].as_str().unwrap()).unwrap();
    let version: u64 = a["version"].as_str().unwrap().parse().unwrap();
    let ua: W = of("ua").try_into().unwrap();
    let scope: [u8; 20] = of("scope").try_into().unwrap();
    let at = format!("{}{:0>64}", &hex(&ua)[2..], &hex(&scope)[2..]);
    let views = match job.entry.as_str() {
        "setPqzScopedKey" => {
            let kem = &a["openKem"];
            let part = |k: &str| unhex(kem[k].as_str().unwrap()).unwrap();
            let open_kem = match kem["scheme"].as_u64().unwrap() {
                0 => vec![],
                s => [vec![s as u8], part("mlkemEk"), part("x25519")].concat(),
            };
            let pop_hash: W = of("pqzPopHash").try_into().unwrap();
            let r = ScopedKeyRecord {
                scope,
                chain_uid: unhex(&t.cfg.chain_profiles[0].chain_uid)
                    .unwrap()
                    .try_into()
                    .unwrap(),
                version,
                pqz_key: &of("pqzKey"),
                pqz_pop_hash: pop_hash,
                open_kem: &open_kem,
                valid_until_block: a["validUntilBlock"].as_str().unwrap().parse().unwrap(),
            };
            let seed = t.sdk.open_seed(&t.seed).unwrap();
            let key = seed.wallet.ua_key(PQZ_KIND, 0, 0).unwrap();
            let sig = unhex(a["sig"]["signature"].as_str().unwrap()).unwrap();
            check_pqz_scoped_key_record_current(
                PQZ_KIND,
                &key.key_data(),
                &ua,
                &r,
                &sig,
                &|_| None,
                &|_, _| None,
                None,
            )
            .unwrap();
            let record = format!("0x{:064x}{}{}", 0xd6, &hex(&pop_hash)[2..], &word(0)[2..]);
            vec![
                (
                    select("pqzScopedKeyLatest(bytes32,address)") + &at,
                    word(version),
                ),
                (
                    select("pqzScopedKeyAt(bytes32,address,uint64)") + &at + &word(version)[2..],
                    record,
                ),
            ]
        }
        "storePqzScopedPop" => {
            let pop = of("pqzPop");
            let record =
                select("pqzScopedKeyAt(bytes32,address,uint64)") + &at + &word(version)[2..];
            let c = t.chain.lock().unwrap();
            let held = c
                .answers
                .iter()
                .find(|(_, d, _)| *d == record)
                .expect("no record of this scope");
            assert_eq!(
                held.2[66..130],
                hex(&scaas_ua::keccak256(&pop))[2..],
                "the hash signed"
            );
            let view = select("pqzScopedPopOf(bytes32,address,uint64)") + &at + &word(version)[2..];
            vec![(view, bytes(&pop))]
        }
        e => panic!("{e}"),
    };
    let mut c = t.chain.lock().unwrap();
    for (data, out) in views {
        let row = (REGISTRY.to_owned(), data, out);
        match last {
            true => c.answers.insert(0, row),
            false => c.head_answers.push(row),
        }
    }
}

async fn made(sdk: &Arc<Sdk>, r: RegisterPqzScopedKey) -> PqzScopedKeyRegistration {
    let v = sdk
        .account()
        .review_pqz_scoped_key(r.clone())
        .await
        .unwrap();
    sdk.account().sign_pqz_scoped_key(r, v).await.unwrap()
}

/// The proofs and the signatures made, and the transactions sent.
fn done(t: &T) -> (u32, u32, usize) {
    let sent = t.chain.lock().unwrap().sent.len();
    (t.sdk.proofs.load(SeqCst), t.sdk.signs.load(SeqCst), sent)
}

fn code<X: std::fmt::Debug>(r: Result<X, SdkError>) -> String {
    r.unwrap_err().code().into()
}

/// The two writes reach the chain by a client of the job API: the review says so before the signature, each object holds the node's
/// named fields and nothing else, and the second is given only once the first one's record is read at a final block.
#[tokio::test(flavor = "multi_thread")]
async fn a_scoped_key_is_given_write_by_write() {
    let t = registry().await;
    token_reads(&t, true, true);
    let acc = t.sdk.account();
    let r = asked(&t, Some(TOKEN));
    let v = acc.review_pqz_scoped_key(r.clone()).await.unwrap();
    let shown = &v.fields;
    let row = |n: &str| shown.iter().find(|f| f.name == n).map(|f| f.value.as_str());
    let who = row("postedBy").unwrap();
    for part in [
        "This wallet sends nothing",
        "your application's own server has to post the two writes",
        "job API",
        "can change nothing in them",
    ] {
        assert!(who.contains(part), "{part}: {who}");
    }
    assert_eq!(row("then"), Some("storePqzScopedPop"));
    assert_eq!(row("args.version"), Some("0"));
    assert_eq!(row("args.scope"), Some(TOKEN));
    assert_eq!(row("args.pqzPopHash"), None, "made at the signing");
    assert_eq!(done(&t), (0, 0, 0), "the review made something");

    // another request than the one shown, or another review than was given
    let other = RegisterPqzScopedKey {
        valid_until_block: UNTIL + 1,
        ..r.clone()
    };
    assert_eq!(
        code(acc.sign_pqz_scoped_key(other, v.clone()).await),
        "PreparedStale"
    );
    let mut less = v.clone();
    less.fields.retain(|f| f.name != "postedBy");
    assert_eq!(
        code(acc.sign_pqz_scoped_key(r.clone(), less).await),
        "PreparedStale"
    );
    assert_eq!(done(&t), (0, 0, 0), "signed over another review");
    let first = acc.sign_pqz_scoped_key(r, v).await.unwrap();
    assert_eq!(done(&t), (1, 1, 0));
    assert_eq!(first.stage, ScopedKeyStage::Record);
    let set = first.job.clone().unwrap();
    assert_eq!(
        (
            set.entry.as_str(),
            set.contract.as_str(),
            set.valid_until_block
        ),
        ("setPqzScopedKey", REGISTRY, Some(UNTIL))
    );
    let now = async || {
        acc.pqz_scoped_key_registration(first.id.clone())
            .await
            .unwrap()
    };
    assert_eq!(now().await, first);
    // its record at the head alone: the second write is not given
    lands(&t, &set, false);
    assert_eq!(
        now().await,
        first,
        "given before the first one's record is final"
    );
    lands(&t, &set, true);
    let second = now().await;
    assert_eq!(second.stage, ScopedKeyStage::Proof);
    let store = second.job.clone().unwrap();
    assert_eq!(
        (store.entry.as_str(), store.valid_until_block),
        ("storePqzScopedPop", None)
    );
    lands(&t, &store, true);
    let last = now().await;
    assert_eq!((last.stage, last.job), (ScopedKeyStage::Landed, None));
    assert_eq!(now().await.stage, ScopedKeyStage::Landed, "kept");
    assert_eq!(done(&t), (1, 1, 0), "this wallet sent something");

    for job in [&set, &store] {
        let v = serde_json::to_value(job).unwrap();
        let mut keys: Vec<_> = v.as_object().unwrap().keys().cloned().collect();
        keys.sort();
        assert_eq!(
            keys,
            ["args", "contract", "entry", "valid_until_block"],
            "no credential"
        );
        fields_are_the_nodes(job);
    }
}

/// The arguments of `job` are the ones the node's allow-list row of its entry names, both directions.
fn fields_are_the_nodes(job: &RegistryJob) {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let node = std::fs::read_to_string(root.join("../../scaas-node/src/typed.rs")).unwrap();
    let head = format!("(\"{}\", REG, \"", job.entry);
    let row = node.split(&head).nth(1).unwrap().split('"').next().unwrap();
    let mut theirs: Vec<_> = row
        .split(',')
        .map(|f| f.split(' ').nth(1).unwrap())
        .collect();
    let args: Value = serde_json::from_str(&job.args).unwrap();
    let mut ours: Vec<_> = args
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    theirs.sort();
    ours.sort();
    assert_eq!(ours, theirs, "{}", job.entry);
    assert!(scaas_ua::wallet::entries::registry_call(&job.entry, &args).is_ok());
}

/// No path of this wallet carries either write: each is refused before anything is read, proved or signed.
#[tokio::test(flavor = "multi_thread")]
async fn a_scoped_key_is_sent_by_no_path_here() {
    let t = registry().await;
    let payer = || KeyRef::Native {
        seed: t.seed.clone(),
        network: "evm".into(),
        index: 0,
    };
    let before = t.requests();
    for (path, why) in [
        (SubmitPath::SelfRelay { payer: payer() }, "GasUnquoted"),
        (
            SubmitPath::Auto {
                payer: Some(payer()),
            },
            "GasUnquoted",
        ),
        (SubmitPath::Gateway, "SubmitPathNone"),
        (SubmitPath::Auto { payer: None }, "SubmitPathNone"),
    ] {
        let r = RegisterPqzScopedKey {
            path: Some(path.clone()),
            ..asked(&t, None)
        };
        assert_eq!(
            code(t.sdk.account().review_pqz_scoped_key(r).await),
            why,
            "{path:?}"
        );
    }
    assert_eq!((done(&t), t.requests()), ((0, 0, 0), before));
}

/// The scope is the one the token reads; the shared one belongs to no `msig`; a token of its own key without the opening asks the
/// holder's word, which the review shows.
#[tokio::test(flavor = "multi_thread")]
async fn a_scoped_key_is_of_the_scope_its_token_reads() {
    let t = registry().await;
    let zero = hex(&[0; 20]);
    let review = async |r| t.sdk.account().review_pqz_scoped_key(r).await;
    let of = |v: &PqzScopedKeyReview, n: &str| {
        v.fields
            .iter()
            .find(|f| f.name == n)
            .map(|f| f.value.clone())
    };
    for (token, own, scope) in [
        (None, false, &*zero),
        (Some(TOKEN), false, &*zero),
        (Some(TOKEN), true, TOKEN),
    ] {
        token_reads(&t, own, true);
        let v = review(asked(&t, token)).await.unwrap();
        assert_eq!(
            of(&v, "args.scope").as_deref(),
            Some(scope),
            "own key: {own}"
        );
        assert_ne!(
            of(&v, "args.openKem.scheme").as_deref(),
            Some("0"),
            "the opening's key"
        );
    }
    // the registry's own record is another call's
    t.chain.lock().unwrap().storage.clear();
    assert_eq!(
        code(review(asked(&t, Some(TOKEN))).await),
        "Argument",
        "a PRECOMPILE token"
    );
    let group = RegisterPqzScopedKey {
        signer: KeyRef::Msig {
            ua: hex(&[0x21; 32]),
            slots: Vec::<MsigSlot>::new(),
        },
        ..asked(&t, None)
    };
    let e = review(group).await.unwrap_err();
    assert!(format!("{e:?}").contains("PqzHolder"), "{e:?}");

    token_reads(&t, true, false);
    let exposed = |a| RegisterPqzScopedKey {
        accept_token_key_exposure: a,
        ..asked(&t, Some(TOKEN))
    };
    for a in [None, accept(&t, REGISTRY)] {
        assert_eq!(
            code(review(exposed(a)).await),
            "TokenKeyExposureNotAccepted"
        );
    }
    let v = review(exposed(accept(&t, TOKEN))).await.unwrap();
    assert_eq!(of(&v, "args.openKem.scheme").as_deref(), Some("0"));
    let want = format!(
        "{} Token {TOKEN} on chain {}.",
        crate::confidential::pqz_key::EXPOSURE,
        t.cfg.chain_profiles[0].chain_uid
    );
    let shown = of(&v, crate::confidential::pqz_key::LINE);
    assert_eq!(shown.as_deref(), Some(&*want), "the acceptance is shown");
    assert_eq!(done(&t), (0, 0, 0));
}

/// Version 0 first, then the highest stored and one. What the registry would refuse of the record is refused in its name before a proof.
#[tokio::test(flavor = "multi_thread")]
async fn a_scoped_key_takes_the_next_version() {
    let t = registry().await;
    let next = async |t: &T| {
        let v = t.sdk.account().review_pqz_scoped_key(asked(t, None)).await;
        let r = v.unwrap().fields;
        r.into_iter()
            .find(|f| f.name == "args.version")
            .unwrap()
            .value
    };
    assert_eq!(next(&t).await, "0");
    let first = made(&t.sdk, asked(&t, None)).await;
    lands(&t, &first.job.unwrap(), true);
    assert_eq!(next(&t).await, "1");
    t.answers("pqzScopedKeyLatest(bytes32,address)", word(7));
    t.chain.lock().unwrap().answers.retain(|(_, d, o)| {
        !(d.starts_with(&select("pqzScopedKeyLatest(bytes32,address)")) && *o == word(0))
    });
    assert_eq!(next(&t).await, "8", "one after the highest stored");

    let (proofs, signs, _) = done(&t);
    t.chain.lock().unwrap().on_rpc = Some(Arc::new(|_, q| {
        refused(q, Some("UAKeyInUse(bytes32,bytes32)"))
    }));
    let e = t.sdk.account().review_pqz_scoped_key(asked(&t, None)).await;
    let e = e.unwrap_err();
    assert!(
        format!("{e:?}").contains(&select("UAKeyInUse(bytes32,bytes32)")[2..]),
        "{e:?}"
    );
    assert_eq!(done(&t), (proofs, signs, 0), "refused before a proof");
}

/// A kill between the two writes, or before the first: the restart gives the same bytes, and a later signing of the same version proves
/// nothing again. A first write whose last block is final without its record is over, never before.
#[tokio::test(flavor = "multi_thread")]
async fn a_scoped_key_keeps_its_one_proof() {
    let t = registry().await;
    let first = made(&t.sdk, asked(&t, None)).await;
    let set: Value = serde_json::from_str(&first.job.as_ref().unwrap().args).unwrap();
    let sdk = reopened(&t, |_| {}).await;
    let now = async |s: &Arc<Sdk>| {
        let acc = s.account();
        let r = acc.pqz_scoped_key_registration(first.id.clone()).await;
        r.unwrap()
    };
    assert_eq!(now(&sdk).await, first, "the same first write");
    // signed again with a later last block: the same proof
    let later = RegisterPqzScopedKey {
        valid_until_block: UNTIL + 1,
        ..asked(&t, None)
    };
    let again = made(&sdk, later).await;
    let args: Value = serde_json::from_str(&again.job.as_ref().unwrap().args).unwrap();
    assert_eq!(
        args["pqzPopHash"], set["pqzPopHash"],
        "another proof of one version"
    );
    assert_ne!(args["sig"], set["sig"]);
    assert_eq!(
        (again.id.as_str(), sdk.proofs.load(SeqCst)),
        (first.id.as_str(), 0)
    );
    // the first signing's record landed; the kill is before the second write
    lands(&t, first.job.as_ref().unwrap(), true);
    let sdk = reopened(&t, |_| {}).await;
    let second = now(&sdk).await.job.unwrap();
    lands(&t, &second, true);
    assert_eq!(now(&sdk).await.stage, ScopedKeyStage::Landed);

    let t = registry().await;
    let first = made(&t.sdk, asked(&t, None)).await;
    let at = async |n: u64| {
        {
            let mut c = t.chain.lock().unwrap();
            (c.finalized, c.head) = (n, n + 2);
        }
        let acc = t.sdk.account();
        let r = acc.pqz_scoped_key_registration(first.id.clone()).await;
        r.unwrap()
    };
    assert_eq!(
        at(UNTIL - 1).await,
        first,
        "ended before its last block is final"
    );
    let over = at(UNTIL).await;
    assert_eq!((over.stage, over.job), (ScopedKeyStage::Expired, None));

    // signed again with an earlier last block: the first record is anyone's to post until its own, so the proof stays till then
    let t = registry().await;
    let first = made(&t.sdk, asked(&t, None)).await;
    let earlier = RegisterPqzScopedKey {
        valid_until_block: UNTIL - 5,
        ..asked(&t, None)
    };
    let again = made(&t.sdk, earlier).await;
    let last = |r: &PqzScopedKeyRegistration| r.job.as_ref().unwrap().valid_until_block;
    assert_eq!((last(&first), last(&again)), (Some(UNTIL), Some(UNTIL - 5)));
    let at = |n: u64| {
        let mut c = t.chain.lock().unwrap();
        (c.finalized, c.head) = (n, n + 2);
    };
    let now = async || {
        let acc = t.sdk.account();
        let r = acc.pqz_scoped_key_registration(first.id.clone()).await;
        r.unwrap()
    };
    at(UNTIL - 5);
    assert_eq!(now().await, again, "ended while the first may land");
    lands(&t, first.job.as_ref().unwrap(), true);
    assert_eq!(
        now().await.stage,
        ScopedKeyStage::Proof,
        "its proof is kept"
    );

    // another device's record of the same version
    let t = registry().await;
    let first = made(&t.sdk, asked(&t, None)).await;
    let (sdk, seed) = setup_as(&t).await;
    let mut r = asked(&t, None);
    r.signer = KeyRef::Ua {
        seed,
        kind: PQZ_KIND,
        account: 0,
        index: 0,
    };
    let other = made(&sdk, r).await;
    lands(&t, &other.job.unwrap(), true);
    let s = t.sdk.account().pqz_scoped_key_registration(first.id).await;
    assert_eq!(s.unwrap().stage, ScopedKeyStage::Superseded);
}

/// The same words on another device over `t`'s chain: its own store, so its own proof; its id of the seed.
async fn setup_as(t: &T) -> (Arc<Sdk>, String) {
    let mut cfg = t.cfg.clone();
    cfg.store = MemoryStore::new();
    let sdk = Sdk::open(cfg).await.unwrap();
    let words = ImportWords {
        label: "main".into(),
        words: sec(WORDS),
        vault_passphrase: sec(PASS),
    };
    let seed = sdk.vault().import_words(words).await.unwrap().id;
    (sdk, seed)
}
