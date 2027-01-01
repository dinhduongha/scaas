// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Plan T40: the EVM chain profiles of `smartcontracts/evm/chain-uids.json` (Ethereum, OP Mainnet, Arbitrum One, Linea; mainnet and
//! testnet each; Hoodi, Ethereum's second testnet, owner 2026-12-16, NET-EVM-0020; Ethereum Classic dropped by the owner 2026-11-22, decisions CLI-SDK-0032; and the chains-arweave plan's T2 and
//! T11: Avalanche C-Chain and Fuji, the two Polkadot Hub chain profiles (Westend dropped by the owner 2026-11-22), Moonbeam and Moonbase Alpha) as release data: the row's chain id
//! and `chain_uid`, the `chain-profile.json` finality, per-transaction cap, transaction type, L1 fee model and disabled kinds. Each
//! chain profile loads; a native send's type follows the chain's base fee; a kind the chain profile disables is `KindDisabled` before
//! anything is signed (owner 2026-11-22: OP and Arbitrum), against the fake chain of `tests/common/fake_chain.rs` answering
//! the chain profile's own identity.
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::expect_used,
    clippy::panic
)]

#[path = "common/fake_chain.rs"]
mod fake_chain;

use fake_chain::{fake, serve};
use scaas_sdk::account::{msig_structure, MsigMemberArgs, MsigRegister, Register, RegisterAttrs};
use scaas_sdk::op::{KeyRef, MsigSlot};
use scaas_sdk::vault::{ImportWords, MemoryStore};
use scaas_sdk::wallet::NativeSend;
use scaas_sdk::{
    ChainProfile, EndpointConfig, Family, Finality, GasBase, GasLine, GasPerByte, GasRows,
    GasTable, GasVerify, L1Fee, Limits, RuntimeChoice, Sdk, SdkConfig, SdkError,
};
use scaas_ua::wallet::{SecretBytes, Wallet};
use serde_json::Value;
use std::sync::Arc;
use zeroize::Zeroizing;

#[allow(dead_code)]
/// `req` reviewed, then signed (ZAP-0077).
async fn reviewed_and_signed(
    acc: &scaas_sdk::account::Account,
    req: scaas_sdk::account::Register,
) -> Result<Vec<std::sync::Arc<scaas_sdk::account::RegistryWrite>>, scaas_sdk::SdkError> {
    acc.prepare_register(acc.review_register(req).await?).await
}

const KEYS: [&str; 15] = [
    "ethereum-mainnet",
    "ethereum-testnet",
    "ethereum-hoodi",
    "op-mainnet",
    "op-testnet",
    "arbitrum-mainnet",
    "arbitrum-testnet",
    "linea-mainnet",
    "linea-testnet",
    // chains-arweave T2 and T11: draft chain profiles; Fuji disables the kinds above its block (owner 2026-11-22)
    "avalanche-mainnet",
    "avalanche-testnet",
    "polkadot-hub-mainnet",
    "polkadot-hub-testnet",
    "moonbeam-mainnet",
    "moonbeam-testnet",
];
const ORACLE: &str = "0x420000000000000000000000000000000000000f";
const EVM: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../smartcontracts/evm");
const PASS: &str = "river-otter-7 ünï";
const REPO: &str = "bench hurt jump file august wise shallow faculty impulse spring exact slush thunder author capable act festival slice deposit sauce coconut afford frown better";

fn json(path: &str) -> Value {
    serde_json::from_str(&std::fs::read_to_string(path).unwrap_or_else(|_| panic!("{path}")))
        .unwrap()
}

/// The `genesisHash` (block 0) of `key`'s chain-uids.json row: what its fake node serves; the chain profile pins the derived
/// `chainUid` (NET-ALL-0022).
fn genesis(key: &str) -> String {
    json(&format!("{EVM}/chain-uids.json"))["chains"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["key"] == key)
        .unwrap()["genesisHash"]
        .as_str()
        .unwrap()
        .into()
}

/// The chain profile of `key` on endpoint `rpc`, with the finality its chain-profile.json states (`None` when it states none), its
/// transaction type and its chain id.
fn chain_profile(key: &str, rpc: &str) -> (ChainProfile, Finality, u8) {
    chain_profile_of(
        key,
        rpc,
        json(&format!("{EVM}/src/chains/{key}/chain-profile.json")),
        &json(&format!("{EVM}/chain-uids.json")),
    )
}

/// [`chain_profile`] over the chain-profile.json `p` and the chain-uids.json table `rows`.
fn chain_profile_of(key: &str, rpc: &str, p: Value, rows: &Value) -> (ChainProfile, Finality, u8) {
    let row = rows["chains"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["key"] == key)
        .unwrap()
        .clone();
    // a chain profile states its finality: the tag or a depth; none is no chain profile (fail closed)
    let finality = match &p["finality"] {
        Value::String(t) if t == "tag" => Finality::Finalized,
        Value::Object(o) => Finality::Depth(o["depth"].as_u64().unwrap()),
        f => panic!("{key}: finality {f}"),
    };

    let c = ChainProfile {
        key: key.into(),
        family: Family::Evm,
        chain_id: row["chainId"].as_u64(),
        chain_uid: row["chainUid"].as_str().unwrap().into(),
        rpc: vec![EndpointConfig {
            url: rpc.into(),
            class: scaas_rpc::Class::Named,
            label: None,
            auth: None,
        }],
        rpc_policy: scaas_rpc::Policy::Failover,
        gateways: vec![],
        registry: None,
        factory: None,
        router: None,
        finality,
        tx_gas_cap: p["txGasCap"].as_u64(),
        tokens: vec![],
        gas: Default::default(),
        gas_opt_in: vec![],
        max_valid_secs: None,
        verifiers: vec![],
        verifier_policy: scaas_rpc::Policy::Failover,
        #[cfg(feature = "pqz")]
        pqz_signers: vec![],
        dexes: vec![],
        wrappers: vec![],
        l1_fee: match p["l1Fee"].as_str() {
            Some("op-stack") => Some(L1Fee::OpStack),
            Some("in-estimate") => Some(L1Fee::InEstimate),
            Some("linea") => Some(L1Fee::Linea),
            None => None,
            Some(m) => panic!("an L1 fee model the SDK does not carry: {m}"),
        },
        pinned_reads: p["pinnedReads"].as_bool().unwrap_or(true),
        #[cfg(feature = "zether-anon")]
        zether_pool: None,
        disabled_kinds: p["disabledKinds"]
            .as_array()
            .map(|a| a.iter().map(|k| k.as_str().unwrap().to_string()).collect())
            .unwrap_or_default(),
        family_params: None,
    };
    (c, finality, p["txType"].as_u64().unwrap() as u8)
}

async fn open(p: ChainProfile) -> (Arc<Sdk>, String) {
    open_with(p, vec![]).await
}

/// [`open`] with the gas tables `gas_tables`.
async fn open_with(p: ChainProfile, gas_tables: Vec<GasTable>) -> (Arc<Sdk>, String) {
    let s = Sdk::open(SdkConfig {
        chain_profiles: vec![p],
        store: MemoryStore::new(),
        authenticator: None,
        rp_id: None,
        runtime: RuntimeChoice::Adopt(tokio::runtime::Handle::current()),
        limits: Limits::default(),
        clock: None,
        gas_tables,
    })
    .await
    .unwrap();
    let sec = |t: &str| {
        Arc::new(SecretBytes::from_zeroizing(Zeroizing::new(t.as_bytes().to_vec())).unwrap())
    };
    let seed = s
        .vault()
        .import_words(ImportWords {
            label: "main".into(),
            words: sec(REPO),
            vault_passphrase: sec(PASS),
        })
        .await
        .unwrap()
        .id;
    (s, seed)
}

fn send(seed: &str, chain: &str, tx_type: Option<u8>) -> NativeSend {
    NativeSend {
        key: KeyRef::Native {
            seed: seed.into(),
            network: "evm".into(),
            index: 0,
        },
        chain: chain.into(),
        to: "0x00000000000000000000000000000000000000aa".into(),
        value: "1000".into(),
        data: None,
        tx_type,
    }
}

/// Every chain profile loads with its own chain id and `chain_uid` and the tag (each chain serves `finalized`); Ethereum shares
/// block 0 with ETC (chain id 61) and differs by chain id; an endpoint answering the other chain of the pair is never used
/// (control: its own chain's endpoint).
#[tokio::test(flavor = "multi_thread")]
async fn each_profile_loads() {
    for key in KEYS {
        let c = fake();
        let (p, finality, _) = chain_profile(key, "http://127.0.0.1:9");
        {
            let mut f = c.lock().unwrap();
            f.chain_id = p.chain_id.unwrap();
            f.genesis = genesis(key);
            f.native_balance = 10u64.pow(18);
            // GasPriceOracle.getL1Fee on an OP Stack chain profile (plan T38)
            f.answers
                .push((ORACLE.into(), "0x49948e0e".into(), format!("0x{:064x}", 7)));
        }
        let url = serve(c.clone()).await;
        let (p, _, _) = chain_profile(key, &url);
        assert_eq!(finality, Finality::Finalized, "{key}: the tag");
        let (s, seed) = open(p.clone()).await;
        s.wallet()
            .prepare_native_send(send(&seed, key, None))
            .await
            .unwrap_or_else(|e| panic!("{key}: {e:?}"));
        // the other chain of the pair: the ETC id over Ethereum's block 0 and back, Fuji's over C-Chain's and back, else the
        // id + 1
        let other = match p.chain_id.unwrap() {
            1 => 61,
            61 => 1,
            43114 => 43113,
            43113 => 43114,
            id => id + 1,
        };
        c.lock().unwrap().chain_id = other;
        let (s, seed) = open(p).await;
        assert!(
            s.wallet()
                .prepare_native_send(send(&seed, key, None))
                .await
                .is_err(),
            "{key}: an endpoint of chain {other} is not this chain profile's"
        );
    }
}

/// A native send's type is the chain profile's (2: every chain profile's head carries a base fee); the same chain profile on a head without a
/// base fee quotes type 0 and refuses an asked type 2 (`TxTypeRefused`).
#[tokio::test(flavor = "multi_thread")]
async fn a_native_send_type_follows_the_base_fee() {
    for key in KEYS {
        for no_base_fee in [false, true] {
            let c = fake();
            let (p, _, ty) = chain_profile(key, "http://127.0.0.1:9");
            {
                let mut f = c.lock().unwrap();
                f.chain_id = p.chain_id.unwrap();
                f.genesis = genesis(key);
                f.native_balance = 10u64.pow(18);
                f.answers
                    .push((ORACLE.into(), "0x49948e0e".into(), format!("0x{:064x}", 7)));
                f.no_base_fee = no_base_fee;
            }
            let url = serve(c.clone()).await;
            let (s, seed) = open(chain_profile(key, &url).0).await;
            let q = s
                .wallet()
                .prepare_native_send(send(&seed, key, None))
                .await
                .unwrap();
            let two = s
                .wallet()
                .prepare_native_send(send(&seed, key, Some(2)))
                .await;
            if no_base_fee {
                assert_eq!(q.quote.tx_type, 0, "{key}: no base fee: legacy");
                assert!(
                    matches!(two, Err(SdkError::TxTypeRefused)),
                    "{key}: type 2 without a base fee"
                );
            } else {
                assert_eq!(
                    (ty, q.quote.tx_type),
                    (2, 2),
                    "{key}: the chain profile's type"
                );
                assert_eq!(two.unwrap().quote.tx_type, 2, "{key}: control");
            }
        }
    }
}

/// Owner 2026-11-22 (decisions ARCH-POS-0020 (2), wired into the SDK the same day): Moonbeam's and Moonbase's `pinnedReads` false
/// reaches the pool, so a pinned read (a balance at one block) is `PinnedReadsUntrusted` by name while a plain read (a native
/// send's quote) works; the twin with `pinned_reads` true on the same chain profile reads the balance; every other chain profile states
/// none and is trusted.
#[tokio::test(flavor = "multi_thread")]
async fn pinned_reads_follow_the_profile() {
    let mut untrusted = 0;
    for key in KEYS {
        let (p, _, _) = chain_profile(key, "http://127.0.0.1:9");
        assert_eq!(
            !p.pinned_reads,
            key.starts_with("moonbeam-"),
            "{key}: pinnedReads"
        );
        for trusted in [p.pinned_reads, true] {
            let c = fake();
            {
                let mut f = c.lock().unwrap();
                f.chain_id = p.chain_id.unwrap();
                f.genesis = genesis(key);
                f.native_balance = 10u64.pow(18);
                f.answers
                    .push((ORACLE.into(), "0x49948e0e".into(), format!("0x{:064x}", 7)));
            }
            let url = serve(c.clone()).await;
            let mut q = chain_profile(key, &url).0;
            q.pinned_reads = trusted;
            let (s, seed) = open(q).await;
            let who = "0x00000000000000000000000000000000000000aa".to_string();
            let b = s.wallet().balances(who, key.into()).await;
            let plain = s.wallet().prepare_native_send(send(&seed, key, None)).await;
            assert!(
                plain.is_ok(),
                "{key}: a plain read works ({:?})",
                plain.err()
            );
            if trusted {
                assert!(b.is_ok(), "{key}: trusted: the pinned read ({:?})", b.err());
            } else {
                assert_eq!(
                    b.err().map(|e| e.code()),
                    Some("PinnedReadsUntrusted"),
                    "{key}"
                );
                untrusted += 1;
            }
        }
    }
    assert_eq!(untrusted, 2, "control: Moonbeam and Moonbase were read");
}

/// The owner's ruling of 2026-11-22 (decisions CLI-SDK-0032): on OP and Arbitrum the kinds whose largest transaction is above the
/// chain's limit are disabled in the chain profile (`mldsa44`, `mldsa65`, `mldsa87`, `pqz`) and every other chain profile disables none; a
/// registration of a disabled kind is `KindDisabled` before anything is read or signed. Twins: a kind that fits on the same
/// chain profile (`fndsa512`), and the disabled kind on a chain profile where it fits (Ethereum), pass the check to the next step (no
/// registry in these chain profiles: `Argument`).
#[tokio::test(flavor = "multi_thread")]
async fn a_disabled_kind_is_refused_before_signing() {
    for key in KEYS {
        let (p, _, _) = chain_profile(key, "http://127.0.0.1:9");
        // owner 2026-11-22: OP and Arbitrum (decisions CLI-SDK-0032); Avalanche Fuji's 32 M block (ARCH-POS-0020)
        let off =
            key.starts_with("op-") || key.starts_with("arbitrum-") || key == "avalanche-testnet";
        let want: Vec<String> = if off {
            ["mldsa44", "mldsa65", "mldsa87", "pqz"]
                .map(String::from)
                .to_vec()
        } else {
            vec![]
        };
        assert_eq!(p.disabled_kinds, want, "{key}");
    }
    // the same rule on Base and Celo (owner 2026-11-22, (2b)): Base Sepolia's 120 M block fits every kind
    for (key, off) in [
        ("base-mainnet", true),
        ("base-testnet", false),
        ("celo-mainnet", true),
        ("celo-testnet", true),
    ] {
        let n = chain_profile(key, "http://127.0.0.1:9")
            .0
            .disabled_kinds
            .len();
        assert_eq!(n, if off { 4 } else { 0 }, "{key}");
    }
    let register = |seed: &str, chain: &str, kind: u16| Register {
        key: KeyRef::Ua {
            seed: seed.into(),
            kind,
            account: 0,
            index: 0,
        },
        chain: chain.into(),
        attrs: RegisterAttrs {
            pqz_key: false,
            kem: false,
            payment_kem: scaas_sdk::account::PaymentKemAttrs::NONE,
        },
        payer: KeyRef::Native {
            seed: seed.into(),
            network: "evm".into(),
            index: 0,
        },
    };
    // a name the SDK does not know is no chain profile (`Argument` at `Sdk::open`); control: the known names
    for (names, ok) in [
        (vec!["mldsa65".to_string(), "pqz".into()], true),
        (vec!["nope".to_string()], false),
    ] {
        let mut p = chain_profile("op-mainnet", "http://127.0.0.1:9").0;
        p.disabled_kinds = names;
        let r = Sdk::open(SdkConfig {
            chain_profiles: vec![p],
            store: MemoryStore::new(),
            authenticator: None,
            rp_id: None,
            runtime: RuntimeChoice::Adopt(tokio::runtime::Handle::current()),
            limits: Limits::default(),
            clock: None,
            gas_tables: vec![],
        })
        .await;
        assert_eq!(r.is_ok(), ok, "{:?}", r.err());
    }
    const MLDSA65: u16 = 0x0131;
    const FNDSA512: u16 = 0x0132;
    for (key, kind, disabled) in [
        ("op-mainnet", MLDSA65, true),
        ("arbitrum-mainnet", MLDSA65, true),
        ("op-mainnet", FNDSA512, false),
        ("arbitrum-mainnet", FNDSA512, false),
        ("ethereum-mainnet", MLDSA65, false),
    ] {
        let c = fake();
        let (p, _, _) = chain_profile(key, "http://127.0.0.1:9");
        {
            let mut f = c.lock().unwrap();
            f.chain_id = p.chain_id.unwrap();
            f.genesis = genesis(key);
        }
        let url = serve(c.clone()).await;
        let (s, seed) = open(chain_profile(key, &url).0).await;
        let r = reviewed_and_signed(&s.account(), register(&seed, key, kind)).await;
        match (disabled, r) {
            (true, Err(SdkError::KindDisabled)) | (false, Err(SdkError::Argument)) => {}
            (_, r) => panic!("{key} {kind:#06x}: {:?}", r.map(|w| w.len())),
        }
    }
}

/// Plan T38's chain profile data: the chain profiles with the OP Stack L1 data fee are exactly Base, Celo and OP (mainnet and testnet), and
/// the SDK's chain profile of each carries `L1Fee::OpStack`.
#[test]
fn the_op_stack_profiles_are_base_celo_and_op() {
    let mut op = vec![];
    for e in std::fs::read_dir(format!("{EVM}/src/chains")).unwrap() {
        let k = e.unwrap().file_name().into_string().unwrap();
        let f = format!("{EVM}/src/chains/{k}/chain-profile.json");
        if std::path::Path::new(&f).exists() && json(&f)["l1Fee"] == "op-stack" {
            op.push(k);
        }
    }
    op.sort();
    assert_eq!(
        op,
        [
            "base-mainnet",
            "base-testnet",
            "celo-mainnet",
            "celo-testnet",
            "op-mainnet",
            "op-testnet"
        ]
    );
    for k in &op {
        let (p, _, _) = chain_profile(k, "http://127.0.0.1:9");
        assert_eq!(p.l1_fee, Some(L1Fee::OpStack), "{k}");
    }
    // T26 B2-1: Arbitrum's L1 cost is in the gas, Linea's in the fees; Ethereum has none (the control)
    for (k, m) in [
        ("arbitrum-mainnet", Some(L1Fee::InEstimate)),
        ("arbitrum-testnet", Some(L1Fee::InEstimate)),
        ("linea-mainnet", Some(L1Fee::Linea)),
        ("linea-testnet", Some(L1Fee::Linea)),
        ("ethereum-mainnet", None),
    ] {
        assert_eq!(chain_profile(k, "http://127.0.0.1:9").0.l1_fee, m, "{k}");
    }
}

/// Spec 2026-12-21-pq-kind-path KP-12: the SDK takes no path from a chain profile. A KP-2-valid declaration of every PQ
/// verify kind's path (`pqPaths`, five kinds, a `source` on each `precompile`, distinct addresses) in a fixture copy of
/// chain-uids.json, the field's own place (evm.md `pq-paths`; review S-2 = D-8, as scaas-node's reader test does), gives
/// the same chain profile as the table without it, and no declared address reaches it: `ChainProfile` carries no path,
/// and the SDK reads each kind's path from the deployed registry alone (`op::tests` `pq_verify_path_is_read_per_kind`).
/// Review R1-S-6: the SDK's own quote too. On one fake chain whose registry says mldsa65's verifier names no precompile (the
/// opposite of the declaration), an `msig` registration signed by an mldsa65 slot (`registry_gas` reads the slot's verify
/// row on the path `line::precompiled` reads) is quoted the same on the table's and on the declared chain profile, at the
/// registry's `cache` row; control: the registry naming a precompile moves both quotes to the row of no path.
#[tokio::test(flavor = "multi_thread")]
async fn a_declared_path_is_not_read_from_the_profile() {
    let table = json(&format!("{EVM}/chain-uids.json"));
    let mut fixtures = vec![];
    let at = |n: u8| format!("0x00000000000000000000000000000000005caa{n:02x}");
    let src = "a pointer for the reviewer (test fixture)";
    for key in KEYS {
        let p = json(&format!("{EVM}/src/chains/{key}/chain-profile.json"));
        let mut declared = table.clone();
        let row = declared["chains"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .find(|r| r["key"] == key)
            .unwrap();
        let row = row.as_object_mut().unwrap();
        row.remove("keepsOwnPrecompiles");
        row.remove("ownPrecompiles");
        row.insert(
            "pqPaths".into(),
            serde_json::json!({
                "mldsa44": {"path": "cache"},
                "mldsa65": {"path": "precompile", "address": at(0xe1), "source": src},
                "mldsa87": {"path": "cache"},
                "fndsa512": {"path": "solidity"},
                "fndsa1024": {"path": "precompile", "address": at(0xe2), "source": src},
            }),
        );
        let (a, b) = (
            chain_profile_of(key, "http://127.0.0.1:9", p.clone(), &table).0,
            chain_profile_of(key, "http://127.0.0.1:9", p.clone(), &declared).0,
        );
        let (a, b) = (format!("{a:?}"), format!("{b:?}"));
        assert_eq!(a, b, "{key}");
        assert!(
            !b.contains("5caae1") && !b.contains("5caae2"),
            "{key}: a declared address reached the chain profile"
        );
        fixtures.push((key, p, declared));
    }
    // R1-S-6: the quotes, over one registry stub
    const REG: &str = "0x00000000000000000000000000000000005ca0e9";
    const V65: &str = "0x00000000000000000000000000000000005ca0c1";
    const MLDSA65: u16 = 0x0131;
    const PRE: u64 = 100_000;
    const CACHE: u64 = 2_000_000;
    let base = |entry: &str, kind: &str, fresh: bool, gas: u64, per_byte| GasBase {
        variant: None,
        entry: entry.into(),
        kind: kind.into(),
        fresh,
        gas,
        per_byte,
        save: None,
        fee_extra: None,
        ua_extra: None,
        per_item: None,
        per_item_also: None,
        regular: None,
    };
    let verify = |gas: u64, path: Option<&str>| GasVerify {
        signer: MLDSA65,
        gas,
        sig_bytes: 0,
        margin: 0,
        per_item: None,
        line: GasLine {
            path: path.map(Into::into),
            ..Default::default()
        },
    };
    // a module table: a chain profile's own ML-DSA rows are read as they are, whatever the path (review X-1)
    let tables = vec![GasTable {
        name: "kp12".into(),
        family: "evm".into(),
        rows: GasRows {
            base: vec![
                base(
                    "transaction",
                    "evm",
                    false,
                    21_000,
                    Some(GasPerByte {
                        input: "calldata".into(),
                        gas: 64,
                        regular: None,
                        measured_max: None,
                    }),
                ),
                base("registerMsig", "msig", true, 200_000, None),
            ],
            verify: vec![verify(PRE, None), verify(CACHE, Some("cache"))],
        },
    }];
    let member = Wallet::from_mnemonic(REPO, "")
        .unwrap()
        .ua_key(MLDSA65, 0, 0)
        .unwrap()
        .ua()
        .unwrap();
    let structure = msig_structure(
        vec![MsigMemberArgs {
            kind: MLDSA65,
            id: format!("0x{}", alloy::hex::encode(member)),
            weight: 1,
        }],
        1,
    )
    .unwrap();
    let sel = |s: &str| fake_chain::keccak_hex(s.as_bytes())[..10].to_string();
    let mut quoted = 0;
    for (key, p, declared) in fixtures {
        // mldsa65 is disabled where it does not fit (CLI-SDK-0032), and a registration's pinned reads are refused where
        // `pinnedReads` is false (`pinned_reads_follow_the_profile`): nothing to quote
        let id = chain_profile(key, "http://127.0.0.1:9").0;
        if id.disabled_kinds.iter().any(|k| k == "mldsa65") || !id.pinned_reads {
            continue;
        }
        let c = fake();
        {
            let mut f = c.lock().unwrap();
            f.chain_id = id.chain_id.unwrap();
            f.genesis = genesis(key);
            f.native_balance = 10u64.pow(18);
            f.answers.push((
                REG.into(),
                sel("isRegistered(bytes32)"),
                format!("0x{:064x}", 0),
            ));
            f.answers.push((
                REG.into(),
                format!("{}{MLDSA65:064x}", sel("verifierOf(uint16)")),
                format!("0x{:0>64}", &V65[2..]),
            ));
        }
        let url = serve(c.clone()).await;
        let mut gas = vec![];
        // (the table's, the declared) with the registry naming no precompile, then naming one (the control)
        for (rows, pre) in [
            (&table, 0u64),
            (&declared, 0),
            (&table, 0x13),
            (&declared, 0x13),
        ] {
            {
                let mut f = c.lock().unwrap();
                let at = sel("PRECOMPILE()");
                f.answers.retain(|(t, d, _)| !(t == V65 && *d == at));
                f.answers.push((V65.into(), at, format!("0x{pre:064x}")));
            }
            let mut cp = chain_profile_of(key, &url, p.clone(), rows).0;
            cp.registry = Some(REG.into());
            cp.gas_opt_in = vec!["kp12".into()];
            let (s, seed) = open_with(cp, tables.clone()).await;
            let ws = s
                .account()
                .prepare_msig_register(MsigRegister {
                    chain: key.into(),
                    structure: structure.clone(),
                    slots: vec![MsigSlot::Member {
                        index: 0,
                        key: KeyRef::Ua {
                            seed: seed.clone(),
                            kind: MLDSA65,
                            account: 0,
                            index: 0,
                        },
                    }],
                    payer: KeyRef::Native {
                        seed,
                        network: "evm".into(),
                        index: 0,
                    },
                })
                .await
                .unwrap_or_else(|e| panic!("{key}: {e:?}"));
            let q = s
                .account()
                .quote_registry_write(ws.last().unwrap().clone())
                .await
                .unwrap_or_else(|e| panic!("{key}: {e:?}"));
            let q = q.expect("not stored yet");
            gas.push((q.gas_limit, q.regular_gas));
        }
        assert_eq!(gas[0], gas[1], "{key}: the declared path moved the quote");
        assert_eq!(
            gas[2], gas[3],
            "{key}: control: the same quote on a precompile"
        );
        assert_eq!(
            gas[1].0.checked_sub(gas[3].0),
            Some(CACHE - PRE),
            "{key}: the registry's cache row, not the declared precompile's"
        );
        quoted += 1;
    }
    // control: Ethereum's three, Linea's two, Avalanche C-Chain and Polkadot Hub's two were quoted
    assert_eq!(quoted, 8);
}
