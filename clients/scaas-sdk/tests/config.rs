// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Plan T1: error names, `Sdk::open`'s checks (each with a valid chain profile as its control), credentials out of `Debug`, the
//! feature bits, `api_version`.

use scaas_rpc::{Class, EndpointAuth, Policy, Secret};
use scaas_sdk::error::{OWN_CODES, SHARED_CODES};
use scaas_sdk::{
    bits, ChainProfile, EndpointConfig, Family, Finality, GasTable, Limits, RuntimeChoice, Sdk,
    SdkConfig, SdkError,
};
use std::collections::BTreeSet;
use std::path::Path;

const MARK: &str = "s3cr3t-marker-7f1e";

fn endpoint(url: &str) -> EndpointConfig {
    EndpointConfig {
        url: url.into(),
        class: Class::Named,
        label: Some("a".into()),
        auth: None,
    }
}

/// An EVM chain profile; a NEAR one in a build without `evm`, which refuses every EVM chain profile (`tests/evm_feature.rs`): these checks
/// are the family's own in neither. One chain per key: the NEAR genesis is `sha256(key)`, and `chain_uid` the word derived from it
/// (NET-ALL-0022, the non-EVM rule), so two keys never share a word.
fn chain_profile(key: &str) -> ChainProfile {
    let evm = cfg!(feature = "evm");
    let id = scaas_ua::sha256(key.as_bytes());
    let uid = scaas_ua::chain_uid_family("near", &id).unwrap();
    ChainProfile {
        key: key.into(),
        family: if evm { Family::Evm } else { Family::Near },
        chain_id: evm.then_some(22779),
        chain_uid: format!(
            "0x{}",
            uid.iter().map(|b| format!("{b:02x}")).collect::<String>()
        ),
        rpc: vec![
            endpoint("http://127.0.0.1:1/"),
            endpoint("http://127.0.0.1:2/"),
        ],
        rpc_policy: Policy::Failover,
        gateways: vec![],
        registry: None,
        factory: None,
        router: None,
        finality: Finality::Depth(12),
        tx_gas_cap: Some(1 << 24),
        gas: Default::default(),
        max_valid_secs: None,
        verifiers: vec![],
        verifier_policy: scaas_rpc::Policy::Failover,
        #[cfg(feature = "pqz")]
        pqz_signers: vec![],
        gas_opt_in: vec![],
        dexes: vec![],
        wrappers: vec![],
        tokens: vec![],
        l1_fee: None,
        pinned_reads: true,
        #[cfg(feature = "zether-anon")]
        zether_pool: None,
        disabled_kinds: vec![],
        family_params: (!evm).then(|| scaas_sdk::FamilyParams::Near {
            genesis: bs58::encode(id).into_string(),
        }),
    }
}

fn config(chain_profiles: Vec<ChainProfile>) -> SdkConfig {
    SdkConfig {
        chain_profiles,
        store: scaas_sdk::vault::MemoryStore::new(),
        authenticator: None,
        rp_id: None,
        runtime: RuntimeChoice::Adopt(tokio::runtime::Handle::current()),
        limits: Limits::default(),
        clock: None,
        gas_tables: vec![],
    }
}

async fn open(chain_profiles: Vec<ChainProfile>) -> Result<(), SdkError> {
    Sdk::open(config(chain_profiles)).await.map(|_| ())
}

fn code(r: Result<(), SdkError>) -> &'static str {
    match r {
        Ok(()) => "Ok",
        Err(e) => e.code(),
    }
}

/// The `=> "Name"` codes of a lower layer's `code()` functions, read from its source (never copied).
fn codes_in(rel: &str) -> BTreeSet<String> {
    let src = std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join(rel)).unwrap();
    src.split("=> \"")
        .skip(1)
        .filter_map(|t| t.split('"').next())
        .filter(|c| !c.is_empty() && c.bytes().all(|b| b.is_ascii_alphanumeric()))
        .map(String::from)
        .collect()
}

#[test]
fn error_codes_are_names() {
    let variants = SdkError::own_variants();
    assert_eq!(variants.len(), OWN_CODES.len());
    for (v, name) in variants.iter().zip(OWN_CODES) {
        assert_eq!(v.code(), *name);
        assert_eq!(v.to_string(), *name);
        assert_eq!(format!("{v:?}"), *name, "Debug is the bare name");
    }
    let own: BTreeSet<_> = OWN_CODES.iter().map(|s| s.to_string()).collect();
    assert_eq!(own.len(), OWN_CODES.len(), "a code declared twice");
    let mut lower = codes_in("../ua-rs/src/wallet/mod.rs");
    lower.extend(codes_in("../ua-rs/src/lib.rs"));
    let rpc = codes_in("../scaas-rpc/src/error.rs");
    assert!(
        rpc.contains("EndpointAllFailed") && lower.contains("VaultOpen"),
        "the lists were read"
    );
    lower.extend(rpc);
    let clash: Vec<_> = own
        .intersection(&lower)
        .filter(|c| !SHARED_CODES.contains(&c.as_str()))
        .collect();
    assert!(
        clash.is_empty(),
        "own codes with a lower layer's name: {clash:?}"
    );
    for s in SHARED_CODES {
        assert!(own.contains(*s) && lower.contains(*s), "{s} is shared");
    }
    // spec §15: the names the app contract also uses, each produced by the SDK or passed through
    for name in [
        "VaultOpen",
        "VaultParams",
        "VaultVersion",
        "VaultFormat",
        "VaultIo",
        "MnemonicInvalid",
        "ChainUnknown",
        "EndpointScheme",
        "EndpointAllFailed",
        "EndpointNoMajority",
        "AbiMismatch",
        "Internal",
    ] {
        assert!(own.contains(name) || lower.contains(name), "{name} missing");
    }
    // pass-through keeps the lower code
    assert_eq!(
        SdkError::from(scaas_ua::wallet::Error::VaultOpen).code(),
        "VaultOpen"
    );
    // one variant for a binding, whichever layer refused
    use scaas_ua::wallet::Error as Ua;
    assert!(matches!(
        (Ua::ProofNotValid.into(), Ua::HandoffMismatch.into()),
        (SdkError::ProofNotValid, SdkError::HandoffMismatch)
    ));
    assert_eq!(
        SdkError::from(scaas_rpc::RpcError::EndpointListEmpty).code(),
        "EndpointListEmpty"
    );
}

/// user-profiles spec §11 "New codes", appended in order after the last code before them (`Cancelled`), then the two store
/// codes §7.2 "Errors" maps by name; `Event`'s three profile events carry no field (no id, name or path).
#[test]
fn profile_codes_appended() {
    let new = [
        "ProfileInUse",
        "ProfileOpen",
        "ProfileUnknown",
        "ProfileNameTaken",
        "ProfileNameInvalid",
        "ProfileLimit",
        "ProfileHiddenLimit",
        "ProfilePartFull",
        "ProfileRootUnsafe",
        "ProfilePassphraseRequired",
        "ProfilePassphraseWeak",
        "ProfileFormat",
        "ProfileVersion",
        "ProfileKdfTooLarge",
        "ProfileKdfOutOfMemory",
        "ProfileSearchTooLarge",
        "ProfileImportOpen",
        "ProfileExportTooLarge",
        "ProfileLocked",
        "ProfileBusy",
        "KeyLocked",
        "ProfileRollback",
        "ProfileDamaged",
        // owner 2026-11-28: two or more hidden matches
        "ProfileHiddenAmbiguous",
        // review B-3 (plan W7): a credential reference the settings name that cannot be read
        "CredentialMissing",
        "CredentialFileReadable",
        // public wraps plan A8 (PWR-0015, PWR-0005)
        "UnderlyingFeeOnTop",
        "PublicWrapsUnfinished",
        // OPL-0005 (PQZ pool L4 Task 4)
        "LaneCommitted",
        // the taxed payment (pqz-tax E1 to E7, PE1 to PE3)
        "QrMalformed",
        "QrSignatureInvalid",
        "QrExpired",
        "QrPayerMismatch",
        "QrTokenNotAllowed",
        "QrFieldUnknown",
        "QrAmountNotAllowed",
        "QrAmountNotScaled",
        "InvoiceUnsigned",
        "TaxReadUnconfirmed",
        "PoolSpendEventUnknown",
        // PQP-0116, PQP-0097, PQP-0098, PQP-0104 (PQZ pool L4 Tasks 19 to 24)
        "AnonDepositUnavailable",
        "AnonPayeeDepositUnfit",
        "AnonBlockTooSmall",
        "AnonContinuationUnfit",
        "AnonExitUnfit",
        "NoFittingPath",
        "RecipientUnverified",
        "ProofNotValid",
        "HandoffMismatch",
        // ABS-0004, ABS-0007: the auditor's rules and a payment built again
        "AuditorNotListed",
        "AuditorNotAssigned",
        "PaymentLanded",
        // ZAP-0077 and PQP-0116: the names both pools share
        "KemKeyNotOwn",
        "KemVersionDedicated",
        "KemDedicationsUnconfirmed",
        "AnonRequestForeign",
        "AnonRequestNone",
        "AnonRequestUnverified",
        "KemHashMismatch",
        "AspListRefused",
        "OpeningRefused",
        "CustodyAttestationRefused",
        "AnonTierRefused",
        "RegistryReleaseUnsupported",
        "ViewKeyCheckUnconfirmed",
        "AnonRecipientKeyMismatch",
        "NoFreeRelayer",
        "TaxRefusalStands",
        "RollOverNeeded",
        "PoolReleaseUnsupported",
        "PoolIndexRefused",
        "PaymentNonceSpent",
        "StateFull",
        // PQP-0116 (PQZ pool L4 Tasks 13, 30), PQP-0097
        "PayoutBundleNotCurrent",
        "PayoutBundleRequired",
        "PayoutBundleMismatch",
        "SignerPathUnconfigured",
        // PFS-0030
        "AuditExportVersion",
        // CLI-SDK-0041, spec §7.1
        "MsigDexFormRefused",
        "ReceiverKindNotAccepted",
        // ABS-0017
        "TokenKeyExposureNotAccepted",
        // PQP-0143
        "RequestAuthDue",
        "RequestAuthRefused",
    ];
    let at = OWN_CODES.iter().position(|c| *c == "Cancelled").unwrap();
    assert_eq!(&OWN_CODES[at + 1..at + 1 + new.len()], &new[..]);
    for (e, name) in [
        (
            scaas_sdk::Event::ProfileIndexMismatch,
            "ProfileIndexMismatch",
        ),
        (scaas_sdk::Event::ProfileRollback, "ProfileRollback"),
        (scaas_sdk::Event::ProfileDamaged, "ProfileDamaged"),
        (
            scaas_sdk::Event::ProfileKeychainStale,
            "ProfileKeychainStale",
        ),
    ] {
        assert_eq!(serde_json::to_value(&e).unwrap(), serde_json::json!(name));
    }
    assert!(
        serde_json::to_value(scaas_sdk::Event::KeystoreChanged { rev: 1 })
            .unwrap()
            .is_object(),
        "control: a variant with a field is an object"
    );
}

/// A code whose variant carries a value is published like every other: an app that lists `OWN_CODES` knows each refusal of the SDK's own.
#[test]
fn codes_with_a_value_are_published() {
    for name in [
        "TX_EXCEEDS_CHAIN_LIMIT",
        "PayIdPaid",
        "RegistrationPqzKeyInUse",
        "SecondAuditorKeyMissing",
        "SecondAuditorAsParty",
        "HiddenFeeUnfit",
        "SecondAuditorPayeesOverCap",
        "QuoteRaised",
    ] {
        let n = OWN_CODES.iter().filter(|c| **c == name).count();
        // its variant carries a quote, which a build without EVM does not have
        let built = name != "QuoteRaised" || cfg!(feature = "evm");
        assert_eq!(n, usize::from(built), "{name}");
    }
}

#[test]
fn broadcast_rejected_is_not_an_error() {
    assert!(!OWN_CODES.contains(&"BroadcastRejected"));
    assert!(
        OWN_CODES.contains(&"Internal"),
        "control: the list is the variants'"
    );
}

#[test]
fn api_version_is_1() {
    assert_eq!(Sdk::api_version(), 1);
}

fn gas_table(name: &str, family: &str) -> GasTable {
    GasTable {
        name: name.into(),
        family: family.into(),
        rows: Default::default(),
    }
}

/// The gas-table rulings (owner 2026-11-19): a chain profile opts in only to tables the SDK holds (the reference table, a module
/// table of the configuration; the reference table only in a build with `wallet`, which quotes), once each; a module table may not take the reference table's name or another table's, and is
/// EVM (the only family with a table today). Each refusal beside its control.
#[tokio::test]
async fn open_checks_gas_tables_and_opt_ins() {
    let with = |opt: &[&str], tables: Vec<GasTable>| {
        let mut p = chain_profile("a");
        p.gas_opt_in = opt.iter().map(|s| s.to_string()).collect();
        let mut c = config(vec![p]);
        c.gas_tables = tables;
        Sdk::open(c)
    };
    let ok = |r: Result<std::sync::Arc<Sdk>, SdkError>| code(r.map(|_| ()));
    assert_eq!(
        ok(with(&["vault"], vec![gas_table("vault", "evm")]).await),
        "Ok"
    );
    // the reference table is data of the quote (`op`, feature `evm`): a build without it holds no reference table, so an
    // opt-in to it names a table the SDK does not hold
    assert_eq!(
        ok(with(&["reference", "vault"], vec![gas_table("vault", "evm")]).await),
        if cfg!(feature = "evm") {
            "Ok"
        } else {
            "Argument"
        }
    );
    assert_eq!(
        ok(with(&["missing"], vec![gas_table("vault", "evm")]).await),
        "Argument"
    );
    assert_eq!(
        ok(with(&["vault", "vault"], vec![gas_table("vault", "evm")]).await),
        "Argument"
    );
    assert_eq!(
        ok(with(&[], vec![gas_table("reference", "evm")]).await),
        "Argument"
    );
    assert_eq!(
        ok(with(
            &[],
            vec![gas_table("vault", "evm"), gas_table("vault", "evm")]
        )
        .await),
        "Argument"
    );
    assert_eq!(
        ok(with(&[], vec![gas_table("vault", "soroban")]).await),
        "Argument"
    );
}

#[tokio::test]
async fn open_refuses_a_profile_without_chain_uid() {
    assert_eq!(code(open(vec![chain_profile("a")]).await), "Ok");
    let uid = chain_profile("a").chain_uid;
    for bad in ["", "0x", &uid[..65], &format!("{}g", &uid[..65]), &uid[2..]] {
        let mut p = chain_profile("a");
        p.chain_uid = bad.to_string();
        assert_eq!(code(open(vec![p]).await), "Argument", "{bad:?}");
    }
}

/// Owner 2026-11-23 (T26 B-22): `Finality::Depth(0)` (the head as final, for decisive and decryption reads) is `Argument` on a
/// real chain profile; a local chain (an EVM chain profile of chain id 31337, anvil's) or a build with `dev-chain-profiles` opens it. Controls:
/// `Depth(1)` on the real chain profile, `Depth(0)` on the local one.
#[tokio::test]
async fn open_refuses_depth_zero_on_a_real_profile() {
    let mut p = chain_profile("a");
    p.finality = Finality::Depth(1);
    assert_eq!(code(open(vec![p.clone()]).await), "Ok", "control: Depth(1)");
    p.finality = Finality::Depth(0);
    let want = if cfg!(feature = "dev-chain-profiles") {
        "Ok"
    } else {
        "Argument"
    };
    assert_eq!(
        code(open(vec![p.clone()]).await),
        want,
        "Depth(0) on a real chain profile"
    );
    if cfg!(feature = "evm") {
        p.chain_id = Some(31337);
        assert_eq!(code(open(vec![p]).await), "Ok", "control: a local chain");
    }
}

#[tokio::test]
async fn open_refuses_two_profiles_one_key() {
    assert_eq!(
        code(open(vec![chain_profile("a"), chain_profile("b")]).await),
        "Ok"
    );
    assert_eq!(
        code(open(vec![chain_profile("a"), chain_profile("a")]).await),
        "Argument"
    );
}

#[tokio::test]
async fn open_refuses_an_empty_rpc_list() {
    let mut p = chain_profile("a");
    p.rpc.truncate(1);
    assert_eq!(code(open(vec![p.clone()]).await), "Ok");
    p.rpc.clear();
    assert_eq!(code(open(vec![p]).await), "EndpointListEmpty");
}

#[tokio::test]
async fn open_refuses_strict_majority_with_one_endpoint() {
    let mut p = chain_profile("a");
    p.rpc_policy = Policy::StrictMajority;
    assert_eq!(code(open(vec![p.clone()]).await), "Ok");
    p.rpc.truncate(1);
    assert_eq!(code(open(vec![p]).await), "Argument");
}

#[tokio::test]
async fn open_refuses_a_gateway_list_that_is_not_http() {
    let mut p = chain_profile("a");
    p.gateways = vec![endpoint("https://127.0.0.1:3/")];
    assert_eq!(code(open(vec![p.clone()]).await), "Ok");
    p.gateways = vec![endpoint("ftp://127.0.0.1:3/")];
    assert_eq!(code(open(vec![p]).await), "EndpointScheme");
}

#[cfg(feature = "pqz")]
fn signer(ua: &str, endpoints: Vec<EndpointConfig>) -> scaas_sdk::config::PqzSignerConfig {
    scaas_sdk::config::PqzSignerConfig {
        ua: ua.into(),
        endpoints,
        stores: vec![],
        sig_max: None,
        request_max_secs: None,
        valid_max_secs: None,
    }
}

/// PQP-0097: a signer named twice, whatever the case of its digits, one of another form, or an endpoint in clear off this machine is
/// refused; loopback, two signers and one without an endpoint open.
#[cfg(feature = "pqz")]
#[tokio::test]
async fn pqz_signers_refused_at_open() {
    let (a, b) = (
        format!("0x{}", "ab".repeat(32)),
        "0x".to_owned() + &"cd".repeat(32),
    );
    let of = |l: Vec<scaas_sdk::config::PqzSignerConfig>| async move {
        let mut p = chain_profile("a");
        p.pqz_signers = l;
        code(open(vec![p]).await)
    };
    let at = |u: &str| vec![endpoint(u)];
    let local = "http://127.0.0.1:3/";
    assert_eq!(
        of(vec![signer(&a, at(local)), signer(&b, vec![])]).await,
        "Ok"
    );
    assert_eq!(of(vec![signer(&a, at("https://v.example/"))]).await, "Ok");
    for (what, l, e) in [
        ("no 0x", vec![signer(&a[2..], at(local))], "Argument"),
        ("short", vec![signer(&a[..64], at(local))], "Argument"),
        ("an address", vec![signer(&a[..42], vec![])], "Argument"),
        (
            "twice",
            vec![
                signer(&a, at(local)),
                signer(&a.to_ascii_uppercase().replace("0X", "0x"), vec![]),
            ],
            "Argument",
        ),
        (
            "in clear",
            vec![signer(&a, at("http://v.example/"))],
            "EndpointScheme",
        ),
    ] {
        assert_eq!(of(l).await, e, "{what}");
    }
}

/// PQP-0143 point 2: a store by its adapter and its place, no credential in either; the places of one signer each under its own name.
#[cfg(feature = "pqz")]
#[tokio::test]
async fn a_signers_stores_refused_at_open() {
    let ua = format!("0x{}", "ab".repeat(32));
    let root = std::env::temp_dir().join(format!("scaas-sdk-stores-{}", std::process::id()));
    let place = root.to_str().unwrap().to_owned();
    let store = |name: &str, adapter: &str, place: &str| scaas_sdk::config::PqzStoreConfig {
        name: name.into(),
        adapter: adapter.into(),
        place: place.into(),
    };
    let of = |stores, endpoints| {
        let mut p = chain_profile("a");
        p.pqz_signers = vec![scaas_sdk::config::PqzSignerConfig {
            stores,
            ..signer(&ua, endpoints)
        }];
        async move { code(open(vec![p]).await) }
    };
    let dir = store("mail", "dir", &place);
    assert_eq!(of(vec![dir.clone()], vec![]).await, "Ok", "stores alone");
    let key = |tail: &str| store("mail", "dir", &format!("{place}{tail}"));
    for (what, l) in [
        ("user information", vec![key("/user:pw@host")]),
        ("a token in the query", vec![key("?token=abc")]),
        ("a fragment", vec![key("#abc")]),
        (
            "a URL",
            vec![store("mail", "dir", "https://u:p@s.example/")],
        ),
        ("no absolute path", vec![store("mail", "dir", "mail")]),
        ("no built adapter", vec![store("mail", "s3", &place)]),
        ("no name", vec![store("", "dir", &place)]),
        ("one name twice", vec![dir.clone(), dir.clone()]),
    ] {
        assert_eq!(of(l, vec![]).await, "Argument", "{what}");
    }
    let named = |label: Option<&str>, port: u16| EndpointConfig {
        label: label.map(str::to_owned),
        ..endpoint(&format!("http://127.0.0.1:{port}/"))
    };
    let two = |a, b| of(vec![], vec![named(a, 3), named(b, 4)]);
    assert_eq!(two(Some("a"), Some("b")).await, "Ok");
    assert_eq!(two(None, None).await, "Ok", "each by its own URL");
    assert_eq!(two(Some("a"), Some("a")).await, "Argument");
    std::fs::remove_dir_all(root).unwrap();
}

/// PQP-0097: the file form of a chain profile. A build that knows `pqz_signers` reads one without it as the empty list.
#[cfg(all(feature = "wasm", feature = "pqz"))]
#[test]
fn profile_without_signers_opens() {
    let mut v = serde_json::to_value(chain_profile("a")).unwrap();
    assert!(v.as_object_mut().unwrap().remove("pqz_signers").is_some());
    let p: ChainProfile = serde_json::from_value(v).unwrap();
    assert!(p.pqz_signers.is_empty());
}

/// And one that does not refuses the whole chain profile that carries it, an empty list too: never dropped.
#[cfg(all(feature = "wasm", not(feature = "pqz")))]
#[test]
fn profile_with_signers_refused_without_the_feature() {
    let mut v = serde_json::to_value(chain_profile("a")).unwrap();
    assert!(serde_json::from_value::<ChainProfile>(v.clone()).is_ok());
    v["pqz_signers"] = serde_json::json!([]);
    let e = serde_json::from_value::<ChainProfile>(v).unwrap_err();
    assert!(e.to_string().contains("pqz_signers"), "{e}");
}

#[tokio::test]
async fn own_runtime_opens_and_drops_inside_async() {
    let mut c = config(vec![chain_profile("a")]);
    c.runtime = RuntimeChoice::Own;
    let sdk = Sdk::open(c).await.unwrap();
    drop(sdk); // an owned runtime dropped from an async context must not panic
}

#[tokio::test]
async fn credentials_never_in_debug() {
    let mut p = chain_profile("a");
    p.rpc[0].url = format!("http://127.0.0.1:1/{MARK}-path?key={MARK}");
    p.rpc[0].auth = Some(EndpointAuth::Bearer(Secret::new(MARK)));
    p.gateways = vec![EndpointConfig {
        url: "http://127.0.0.1:9/".into(),
        class: Class::Named,
        label: None,
        auth: Some(EndpointAuth::Hmac(Secret::new(MARK))),
    }];
    let c = config(vec![p.clone()]);
    let dbg = format!("{c:?}");
    assert!(
        dbg.contains("Bearer") || dbg.contains("<secret>"),
        "control: the endpoint is printed: {dbg}"
    );
    assert!(!dbg.contains(MARK), "{dbg}");
}

#[tokio::test]
async fn errors_carry_no_input() {
    let mut p = chain_profile("a");
    p.rpc[0].url = format!("http://127.0.0.1:1/{MARK}-path?key={MARK}");
    p.rpc[0].auth = Some(EndpointAuth::Bearer(Secret::new(MARK)));
    // the errors of every refusal on that chain profile
    let mut errs = vec![];
    let mut q = p.clone();
    q.chain_uid = MARK.into();
    errs.push(open(vec![q]).await);
    let mut q = p.clone();
    q.rpc[1].url = format!("ftp://{MARK}/");
    errs.push(open(vec![q]).await);
    let mut q = p.clone();
    q.rpc[1].url = q.rpc[0].url.clone();
    errs.push(open(vec![q]).await);
    errs.push(open(vec![p.clone(), p]).await);
    for e in errs {
        let e = e.unwrap_err();
        assert!(!format!("{e:?} {e}").contains(MARK), "{e:?}");
    }
}

#[test]
fn features_bits_match_the_build() {
    let f = Sdk::features();
    assert_eq!(f & bits::VAULT, bits::VAULT);
    assert_eq!(f & (1 << 12), 0, "bit 12 is never reused");
    let expect = [
        (cfg!(feature = "account"), bits::ACCOUNT),
        (cfg!(feature = "wallet"), bits::WALLET),
        (cfg!(feature = "evm"), bits::EVM),
        (cfg!(feature = "zether"), bits::ZETHER),
        (cfg!(feature = "pqz"), bits::PQZ),
        (cfg!(feature = "dex"), bits::DEX),
        (cfg!(feature = "admin"), bits::ADMIN),
        (cfg!(feature = "file-store"), bits::FILE_STORE),
        (cfg!(feature = "mlock"), bits::MLOCK),
        (cfg!(feature = "classical-roots"), bits::CLASSICAL_ROOTS),
        (cfg!(feature = "user-profile"), bits::USER_PROFILE),
        (cfg!(feature = "test-hooks"), bits::TEST_HOOKS),
    ];
    // user-profiles UP4: the two bits appended after `dev-chain-profiles`' 32
    assert_eq!([bits::USER_PROFILE, bits::TEST_HOOKS], [1 << 33, 1 << 34]);
    for (on, bit) in expect {
        assert_eq!(f & bit != 0, on, "bit {bit:#x}");
    }
    // spec §3.3's numbers, by name
    assert_eq!(
        [
            bits::VAULT,
            bits::ACCOUNT,
            bits::WALLET,
            bits::ZETHER,
            bits::PQZ,
            bits::DEX,
            bits::ADMIN,
            bits::MLOCK,
            bits::FILE_STORE,
            bits::CLASSICAL_ROOTS,
            bits::EVM
        ],
        [
            1 << 0,
            1 << 1,
            1 << 2,
            1 << 4,
            1 << 5,
            1 << 10,
            1 << 11,
            1 << 13,
            1 << 22,
            1 << 24,
            1 << 30
        ]
    );
    let sets = [
        bits::PQZ_SET_N2048_KMAX1024,
        bits::PQZ_SET_N2304_KMAX4096,
        bits::PQZ_SET_N2560_KMAX16384,
        bits::PQZ_SET_N2816_KMAX65536,
    ];
    assert_eq!(sets, [1 << 6, 1 << 7, 1 << 8, 1 << 9]);
    let full = bits::VAULT
        | bits::ACCOUNT
        | bits::WALLET
        | bits::ZETHER
        | bits::PQZ
        | bits::PQZ_SET_N2304_KMAX4096
        | bits::DEX
        | bits::ADMIN;
    // the plan's two builds: `--no-default-features --features vault` and F (plus the defaults F runs with)
    if cfg!(all(
        feature = "zether",
        feature = "pqz-set-n2304-kmax4096",
        feature = "dex",
        feature = "admin"
    )) {
        assert_eq!(f & full, full);
    }
    if !cfg!(feature = "account")
        && !cfg!(feature = "file-store")
        && !cfg!(feature = "mlock")
        && !cfg!(feature = "pqz")
    {
        assert_eq!(f, bits::VAULT);
    }
}

/// Wave-2 review E-1: the app's `Limits::max_fee_per_gas` and `max_cost` are 1 to 78 ASCII digits (the user profile caps' own rule),
/// else `Argument` when the `Sdk` opens: `1_000` (which a number parser skipping `_` reads as 1000, but a cap compared with
/// it as text reads as longer) and an empty or 79-digit string are refused; the control, digits, opens.
#[tokio::test(flavor = "multi_thread")]
async fn limits_are_digits_only() {
    let with = |fee: &str, cost: &str| {
        let mut c = config(vec![]);
        c.limits.max_fee_per_gas = fee.into();
        c.limits.max_cost = cost.into();
        c
    };
    for (fee, cost) in [
        ("1_000", "1000"),
        ("1000", "1_000000000000000000"),
        ("", "1000"),
        ("1000", &"9".repeat(79)),
        ("+1000", "1000"),
    ] {
        let r = Sdk::open(with(fee, cost)).await.map(|_| ());
        assert_eq!(code(r), "Argument", "{fee} {cost}");
    }
    let r = Sdk::open(with("1000", &"9".repeat(78))).await.map(|_| ());
    assert_eq!(code(r), "Ok", "the control");
}

/// Zether anonymity L4 Task 1 (ZAP-0077's last column, round 2's two additions): each refusal the SDK owns answers from the
/// one code table, once, spelled as the spec spells it; the three `scaas-ua` also raises (`AnonRequestForeign`,
/// `AnonRequestUnverified`, `KemHashMismatch`) are shared codes, and `scaas-ua`'s error maps to the SDK's variant, never a
/// second form `Ua(..)`; the reused codes stay.
#[test]
fn every_pool_refusal_has_one_code() {
    const POOL: [&str; 17] = [
        "KemKeyNotOwn",
        "KemVersionDedicated",
        "KemDedicationsUnconfirmed",
        "AnonRequestForeign",
        "AnonRequestNone",
        "AnonRequestUnverified",
        "KemHashMismatch",
        "HandoffMismatch",
        "AspListRefused",
        "OpeningRefused",
        "CustodyAttestationRefused",
        "AnonTierRefused",
        "RegistryReleaseUnsupported",
        "ViewKeyCheckUnconfirmed",
        "AnonRecipientKeyMismatch",
        "NoFreeRelayer",
        "PoolIndexRefused",
    ];
    for name in POOL.iter().chain(&[
        "GasAboveTxCap",
        "GasAboveBlockShare",
        "GasFieldUnknown",
        "Argument",
    ]) {
        assert_eq!(
            OWN_CODES.iter().filter(|c| *c == name).count(),
            1,
            "{name} in the code table once"
        );
        let v = SdkError::own_variants()
            .into_iter()
            .find(|v| v.code() == *name)
            .unwrap();
        assert_eq!(v.to_string(), *name);
    }
    use scaas_ua::wallet::Error;
    for (e, name) in [
        (Error::AnonRequestForeign, "AnonRequestForeign"),
        (Error::AnonRequestUnverified, "AnonRequestUnverified"),
        (Error::KemHashMismatch, "KemHashMismatch"),
    ] {
        assert!(SHARED_CODES.contains(&name), "{name} shared");
        let got = SdkError::from(e);
        assert!(!matches!(got, SdkError::Ua(_)), "{name} answered as Ua(..)");
        assert_eq!(got.code(), name);
    }
    assert!(
        matches!(SdkError::from(Error::VaultOpen), SdkError::Ua(_)),
        "control: an unshared code passes through"
    );
}
