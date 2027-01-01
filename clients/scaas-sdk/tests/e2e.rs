// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Plan T12's e2e pay on `anvil` (gate `sdk-e2e`, ignored by default: needs `anvil`, `forge` and `cast` in PATH and
//! `smartcontracts/evm/lib`): the contracts' own `script/Deploy.s.sol` deploys the factory and a demo `NormalToken` holding
//! half its supply for the seed's EVM key; the SDK prepares a `mtxPay` with `PayMeta` v3, quotes a self-relay by that key
//! (a chain profile gas row: the table has no native-key row yet), submits it (sign → write → simulate → send), and follows it to
//! `Landed` by the token's executed event. Local only; nothing leaves the machine.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[cfg(feature = "app-core")]
#[path = "common/prepared.rs"]
mod prepared;
#[cfg(feature = "app-core")]
use prepared::SignPrepared as _;
use scaas_sdk::op::{BlsMultiPart, KeyRef, OpState, SubmitPath};
use scaas_sdk::vault::{ImportWords, MemoryStore};
use scaas_sdk::wallet::{Envelope, Pay, PayBody, PayMeta, Transfer};
use scaas_sdk::{
    ChainProfile, EndpointConfig, Family, Finality, GasBase, GasRows, GasVerify, Limits,
    ListedToken, RuntimeChoice, Sdk, SdkConfig,
};
use scaas_ua::wallet::{Network, SecretBytes, Wallet};
#[cfg(feature = "app-core")]
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;
use zeroize::Zeroizing;

const PASS: &str = "river-otter-7 ünï";
#[path = "common/anvil.rs"]
mod anvil_chain;
use anvil_chain::*;
#[cfg(any(feature = "zether-anon", all(feature = "dex", feature = "account")))]
#[path = "common/fake_http.rs"]
mod fake_http;

#[allow(dead_code)]
/// `req` reviewed, then signed (ZAP-0077).
async fn reviewed_and_signed(
    acc: &scaas_sdk::account::Account,
    req: scaas_sdk::account::Register,
) -> Result<Vec<std::sync::Arc<scaas_sdk::account::RegistryWrite>>, scaas_sdk::SdkError> {
    acc.prepare_register(acc.review_register(req).await?).await
}

fn sec(s: &str) -> Arc<SecretBytes> {
    Arc::new(SecretBytes::from_zeroizing(Zeroizing::new(s.as_bytes().to_vec())).unwrap())
}

fn endpoint(url: &str) -> EndpointConfig {
    EndpointConfig {
        url: url.into(),
        class: scaas_rpc::Class::Named,
        label: None,
        auth: None,
    }
}

/// An SDK over one `anvil` chain profile (`Depth(0)`: anvil mines a block per transaction) with the repository seed imported; the
/// seed id.
async fn sdk_on(chain_profile: ChainProfile) -> (Arc<Sdk>, String) {
    let sdk = Sdk::open(SdkConfig {
        chain_profiles: vec![chain_profile],
        store: MemoryStore::new(),
        authenticator: None,
        rp_id: None,
        runtime: RuntimeChoice::Adopt(tokio::runtime::Handle::current()),
        limits: Limits::default(),
        clock: None,
        gas_tables: vec![],
    })
    .await
    .unwrap();
    let seed = sdk
        .vault()
        .import_words(ImportWords {
            label: "main".into(),
            words: sec(REPO),
            vault_passphrase: sec(PASS),
        })
        .await
        .unwrap()
        .id;
    (sdk, seed)
}

/// The operation `op` followed to a terminal state (30 s at most).
async fn follow(sdk: &Arc<Sdk>, op: String) -> OpState {
    for _ in 0..60 {
        let s = sdk.op().state(op.clone()).await.unwrap();
        if s.is_terminal() {
            return s;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    sdk.op().state(op).await.unwrap()
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// KP-23 (spec 2026-12-21-pq-kind-path, review V-8): the harness refuses an anvil at osaka by the live fork gate's name,
/// before any broadcast (the deploy key's nonce 0, read before the anvil stops); at amsterdam it passes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs anvil, forge, cast and python3 (gate sdk-e2e)"]
async fn fork_gate_refuses_osaka() {
    let e = match anvil_on("osaka").await {
        Err(e) => e,
        Ok(_) => panic!("an anvil at osaka passed the gate"),
    };
    assert!(
        e.contains("[fork-gate] FAIL FORK_NO_EIP8037") && e.ends_with("nonce: 0"),
        "{e}"
    );
    // the positive control: the same harness at amsterdam passes the gate
    anvil_on("amsterdam")
        .await
        .unwrap_or_else(|e| panic!("amsterdam refused: {e}"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs anvil, forge, cast and smartcontracts/evm/lib (gate sdk-e2e)"]
async fn e2e_pay_on_anvil() {
    let (_anvil, rpc) = anvil().await;
    let rpc = rpc.as_str();
    let port = rpc.rsplit(':').next().unwrap();
    // the seed's EVM key 0: the token holder, the payer and the signer of the pay (a native id signs its own digest)
    let holder = funded_holder(rpc);
    let name = format!("local-31337-{port}-testnet");
    let dep = deploy(
        rpc,
        &name,
        &[("DEMO_SUPPLY", "1000000000000"), ("DEMO_HOLDER", &holder)],
    );
    let token = dep["demo_token"].as_str().unwrap().to_ascii_lowercase();
    let uid = chain_uid_at(rpc);
    let chain_profile = ChainProfile {
        key: "anvil".into(),
        family: Family::Evm,
        chain_id: Some(31337),
        chain_uid: uid,
        rpc: vec![endpoint(rpc)],
        rpc_policy: scaas_rpc::Policy::Failover,
        gateways: vec![],
        registry: None,
        factory: None,
        router: None,
        finality: Finality::Depth(0),
        tx_gas_cap: Some(1 << 24),
        tokens: vec![ListedToken {
            address: token.clone(),
            symbol: "DEMO".into(),
            decimals: 0,
        }],
        // a measured figure for this chain (ruling B: the table has no native-key `mtxPay` row yet), rounded up
        gas: with_tx(GasRows {
            base: vec![GasBase {
                variant: None,
                per_item_also: None,
                entry: "mtxPay".into(),
                kind: "token".into(),
                fresh: true,
                gas: 400_000,
                per_byte: None,
                save: None,
                fee_extra: None,
                ua_extra: None,
                per_item: None,
                regular: None,
            }],
            verify: vec![GasVerify {
                line: Default::default(),
                signer: 0,
                gas: 0,
                sig_bytes: 0,
                margin: 0,
                per_item: None,
            }],
        }),
        max_valid_secs: None,
        verifiers: vec![],
        verifier_policy: scaas_rpc::Policy::Failover,
        #[cfg(feature = "pqz")]
        pqz_signers: vec![],
        gas_opt_in: vec!["reference".into()],
        dexes: vec![],
        wrappers: vec![],
        l1_fee: None,
        pinned_reads: true,
        #[cfg(feature = "zether-anon")]
        zether_pool: None,
        disabled_kinds: vec![],
        family_params: None,
    };
    let (sdk, seed) = sdk_on(chain_profile).await;
    let key = KeyRef::Native {
        seed: seed.clone(),
        network: "evm".into(),
        index: 0,
    };
    let now = now();
    let p = sdk
        .wallet()
        .prepare_pay(Pay {
            signer: key.clone(),
            chain: "anvil".into(),
            token: token.clone(),
            to: format!("0x{}{}", "00".repeat(12), "cafe".repeat(10)),
            value: "1000".into(),
            meta: PayMeta {
                salt: None,
                pay_no: Some("01890a5d-ac96-774b-bcce-b302099a8057".into()),
                save: false,
                body: PayBody::Note { note: "e2e".into() },
            },
            envelope: Envelope {
                valid_until: now + 600,
                mode: 0,
                relayer: None,
                fee: "0".into(),
                fee_recipient: None,
            },
        })
        .await
        .unwrap();
    assert_eq!(p.entry(), "mtxPay");
    let q = sdk
        .op()
        .quote(p.clone(), SubmitPath::SelfRelay { payer: key })
        .await
        .unwrap();
    let sub = sdk.subscribe();
    let op = sdk.op().submit(p, q).await.unwrap();
    // the send task: simulated after the write, then sent
    let mut sent = None;
    for _ in 0..100 {
        if let Some(scaas_sdk::Event::OpState { op: o, state }) = sub.next(200).await {
            if o == op {
                sent = Some(state);
                break;
            }
        }
    }
    assert_eq!(
        sent,
        Some(OpState::InFlight {
            detail: scaas_sdk::InFlight::Sent
        }),
        "simulated and sent"
    );
    let last = follow(&sdk, op).await;
    assert!(matches!(last, OpState::Landed { .. }), "{last:?}");
}

/// The seed's UA `kind` of wallet `account` (index 0) registered through the SDK (plan T13): each registry write quoted,
/// self-relayed by the seed's EVM key and followed to `Landed` by its record; the UA.
#[cfg(feature = "account")]
async fn register_with_sdk(
    sdk: &Arc<Sdk>,
    seed: &str,
    kind: u16,
    account: u32,
    kem: bool,
) -> String {
    let attrs = scaas_sdk::account::RegisterAttrs {
        pqz_key: false,
        kem,
        payment_kem: scaas_sdk::account::PaymentKemAttrs::NONE,
    };
    register_attrs(sdk, seed, kind, account, attrs).await
}

/// As [`register_with_sdk`], with `attrs`.
#[cfg(feature = "account")]
async fn register_attrs(
    sdk: &Arc<Sdk>,
    seed: &str,
    kind: u16,
    account: u32,
    attrs: scaas_sdk::account::RegisterAttrs,
) -> String {
    use scaas_sdk::account::Register;
    let acc = sdk.account();
    let writes = reviewed_and_signed(
        &acc,
        Register {
            key: KeyRef::Ua {
                seed: seed.into(),
                kind,
                account,
                index: 0,
            },
            chain: "anvil".into(),
            attrs,
            payer: KeyRef::Native {
                seed: seed.into(),
                network: "evm".into(),
                index: 0,
            },
        },
    )
    .await
    .unwrap();
    assert!(!writes.is_empty());
    let ua = writes[0].ua();
    for w in writes {
        let q = acc
            .quote_registry_write(w.clone())
            .await
            .unwrap()
            .expect("not stored yet");
        let op = acc.submit_registry_write(w.clone(), q).await.unwrap();
        let s = follow(sdk, op).await;
        assert!(matches!(s, OpState::Landed { .. }), "{}: {s:?}", w.entry());
    }
    ua
}

/// A `NORMAL_ZETHER` token (kind 2, version 1: BUNDLE, no auditor, scale 1) created through `factory` by the deployer, its
/// supply held by `holder`; the token.
#[cfg(feature = "zether")]
fn zether_token(rpc: &str, factory: &str, holder: &str) -> String {
    let z = format!("0x{}", "00".repeat(32));
    let a = format!("0x{}", "00".repeat(20));
    let off = format!("(2,[],0,false,0,{z},0)");
    let reg = format!("({a},0,0,{z},{z})");
    zether_token_of(rpc, factory, holder, ["2", "1", &z, &z, &off, &reg])
}

/// As [`zether_token`], of `[kind, features, admin, issuer, zetherPool, regulated]`.
#[cfg(feature = "zether")]
fn zether_token_of(rpc: &str, factory: &str, holder: &str, of: [&str; 6]) -> String {
    let [kind, features, admin, issuer, pool, reg] = of;
    let z = format!("0x{}", "00".repeat(32));
    let a = format!("0x{}", "00".repeat(20));
    let cfg = format!(
        "(Zether e2e,zE2E,6,{features},0,{admin},({z},{z},{z},{issuer},{z},{z}),1000000,{holder},[],(0,0),\
         (0x,1,1099511627776,0,0,0,0,0,{z},false,0,0,0,false,false,0,(0,0,0,0,0,{z},false,[],0),\
         {pool}),0,{a},0,0,{reg})"
    );
    let init = cast(&[
        "abi-encode",
        "f((string,string,uint8,uint256,uint256,bytes32,(bytes32,bytes32,bytes32,bytes32,bytes32,bytes32),uint256,address,\
         (address,uint256,uint256)[],(uint32,uint16),(bytes,uint256,uint256,uint256,uint8,uint8,uint256,uint8,bytes32,bool,\
         uint8,uint64,uint64,bool,bool,uint8,(uint8,uint8,uint8,uint8,uint8,bytes32,bool,uint64[],uint64),\
         (uint8,uint64[],uint8,bool,uint8,bytes32,uint8)),uint64,address,uint256,uint256,(address,uint64,uint64,bytes32,bytes32)))",
        &cfg,
    ]);
    let sig = "createToken(uint8,uint64,bytes,bytes32)";
    let salt = format!("0x{}", "5a".repeat(32));
    let base = ["--rpc-url", rpc, factory, sig, kind, "1", &init, &salt];
    let t = cast(&[&["call", "--from", DEPLOYER_ADDRESS][..], &base[..]].concat());
    cast(&[&["send", "--private-key", DEPLOYER][..], &base[..]].concat());
    format!("0x{}", &t[t.len() - 40..]).to_ascii_lowercase()
}

/// The chain profile of the Zether stack deployed on the `anvil` at `rpc`, and a `NORMAL_ZETHER` token of the holder's.
#[cfg(all(feature = "zether", feature = "account"))]
fn zether_on(rpc: &str) -> (ChainProfile, String) {
    let port = rpc.rsplit(':').next().unwrap();
    let holder = funded_holder(rpc);
    let name = format!("local-31337-{port}-testnet");
    let dep = deploy(rpc, &name, &[("DEPLOY_ZETHER", "true")]);
    let factory = dep["token_factory"].as_str().unwrap().to_ascii_lowercase();
    let registry = dep["zether_registry"]
        .as_str()
        .unwrap()
        .to_ascii_lowercase();
    let token = zether_token(rpc, &factory, &holder);
    let uid = chain_uid_at(rpc);
    let chain_profile = ChainProfile {
        key: "anvil".into(),
        family: Family::Evm,
        chain_id: Some(31337),
        chain_uid: uid,
        rpc: vec![endpoint(rpc)],
        rpc_policy: scaas_rpc::Policy::Failover,
        gateways: vec![],
        registry: Some(registry),
        factory: Some(factory),
        router: None,
        finality: Finality::Depth(0),
        tx_gas_cap: Some(1 << 24),
        tokens: vec![],
        // T26 B2-1: no transaction row, no figure (an app's figure included): the test's chain carries Ethereum's
        // (the wave-2 fix round's root cause of this test's `GasUnquoted`, red since 1d5490233)
        gas: with_tx(GasRows::default()),
        max_valid_secs: None,
        verifiers: vec![],
        verifier_policy: scaas_rpc::Policy::Failover,
        #[cfg(feature = "pqz")]
        pqz_signers: vec![],
        gas_opt_in: vec!["reference".into()],
        dexes: vec![],
        wrappers: vec![],
        l1_fee: None,
        pinned_reads: true,
        #[cfg(feature = "zether-anon")]
        zether_pool: None,
        disabled_kinds: vec![],
        family_params: None,
    };
    (chain_profile, token)
}

/// Plan T15's e2e (spec §9.1, §9.4): on `anvil` with the Zether stack (`DEPLOY_ZETHER=1`), the seed's Zether UAs of accounts
/// 0 and 1 registered first through the SDK (plan T13; owner-approved T16-d), a `NORMAL_ZETHER` token created through the factory; the seed's EVM key shields 1234 to account
/// 0's Zether UA and rolls it over, the Zether UA transfers 100 to account 1's (the proof over the reading layer's words,
/// self-relayed by the EVM key), and the balances read back through the reading layer: 1134 spendable, 100 pending.
/// Then 34 more with account 2 as the payment's second auditor, which lists and reads the entry the token wrote (SAU-0038, SAU-0042).
#[cfg(all(feature = "zether", feature = "account"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs anvil, forge, cast and smartcontracts/evm/lib (gate sdk-e2e)"]
async fn e2e_zether_shield_transfer_balance_on_anvil() {
    use scaas_sdk::confidential::{
        ZetherAuditLeg, ZetherAuditPaid, ZetherBalanceRequest, ZetherLeg, ZetherRollOver,
        ZetherSecondAuditor, ZetherSecondAuditorListRequest, ZetherSecondAuditorReadRequest,
        ZetherShield, ZetherTransfer, ZetherTransferMulti,
    };
    let (_anvil, rpc) = anvil().await;
    let rpc = rpc.as_str();
    let (mut chain_profile, token) = zether_on(rpc);
    // no chain has a measured row of a payment with a second auditor (SAU-0070): the test's own figures, no measurement
    chain_profile.gas.base.push(GasBase {
        variant: Some("legs-1.no-copy.inline".into()),
        per_item_also: None,
        entry: "mtxConfidentialTransferSecondAuditor".into(),
        kind: "zether".into(),
        fresh: true,
        gas: 14_000_000,
        per_byte: None,
        save: None,
        fee_extra: None,
        ua_extra: None,
        per_item: None,
        regular: None,
    });
    chain_profile.gas.verify.push(GasVerify {
        line: Default::default(),
        signer: 0x0141,
        gas: 0,
        sig_bytes: 0,
        margin: 0,
        per_item: None,
    });
    let (sdk, seed) = sdk_on(chain_profile).await;
    let zether = 0x0141; // zether-bls12381
    let ua0 = register_with_sdk(&sdk, &seed, zether, 0, false).await;
    let ua1 = register_with_sdk(&sdk, &seed, zether, 1, false).await;
    let ua2 = register_with_sdk(&sdk, &seed, zether, 2, false).await;
    let conf = sdk.confidential();
    assert_eq!(conf.zether_key(seed.clone(), 0).await.unwrap().ua, ua0);
    let payer = KeyRef::Native {
        seed: seed.clone(),
        network: "evm".into(),
        index: 0,
    };
    let env = || Envelope {
        valid_until: now() + 600,
        mode: 0,
        relayer: None,
        fee: "0".into(),
        fee_recipient: None,
    };
    // self-relayed by the EVM key; the app's gas figure (no table row for these entries on anvil)
    let run = |p: Arc<scaas_sdk::op::Prepared>, gas: u64| {
        let (sdk, payer) = (sdk.clone(), payer.clone());
        async move {
            let q = sdk
                .op()
                .quote_with_gas(p.clone(), SubmitPath::SelfRelay { payer }, gas)
                .await
                .unwrap();
            let op = sdk.op().submit(p, q).await.unwrap();
            follow(&sdk, op).await
        }
    };
    let balance = |account: u32, pending: bool| {
        let (conf, seed, token) = (conf.clone(), seed.clone(), token.clone());
        async move {
            conf.zether_balance(ZetherBalanceRequest {
                seed,
                account,
                chain: "anvil".into(),
                token,
                pending,
                table_bits: None,
                bound_bits: None,
            })
            .await
            .unwrap()
            .amount
        }
    };
    let p = conf
        .prepare_zether_shield(ZetherShield {
            signer: payer.clone(),
            chain: "anvil".into(),
            token: token.clone(),
            batch: "1".into(),
            to_ua: ua0.clone(),
            amount: "1234".into(),
            envelope: env(),
        })
        .await
        .unwrap();
    let s = run(p, 1_000_000).await;
    assert!(matches!(s, OpState::Landed { .. }), "shield: {s:?}");
    assert_eq!(balance(0, true).await, "1234", "pending after the shield");
    let p = conf
        .prepare_zether_roll_over(ZetherRollOver {
            signer: payer.clone(),
            chain: "anvil".into(),
            token: token.clone(),
            batch: "1".into(),
            ua: ua0.clone(),
            n: "1".into(),
            envelope: env(),
        })
        .await
        .unwrap();
    let s = run(p, 1_000_000).await;
    assert!(matches!(s, OpState::Landed { .. }), "roll-over: {s:?}");
    assert_eq!(
        balance(0, false).await,
        "1234",
        "spendable after the roll-over"
    );
    let head: u64 = cast(&["block-number", "--rpc-url", rpc]).parse().unwrap();
    let p = conf
        .prepare_zether_transfer(ZetherTransfer {
            seed: seed.clone(),
            account: 0,
            chain: "anvil".into(),
            token: token.clone(),
            batch: "1".into(),
            to_ua: ua1.clone(),
            amount: "100".into(),
            valid_until_block: head + 1000,
            envelope: env(),
            table_bits: None,
            bound_bits: None,
            auditor: None,
            auditor_of: None,
            auditor_check: 0,
            rebuilds: None,
        })
        .await
        .unwrap();
    assert_eq!(p.entry(), "mtxConfidentialTransferSingle");
    let s = run(p, 9_000_000).await;
    assert!(matches!(s, OpState::Landed { .. }), "transfer: {s:?}");
    assert_eq!(
        balance(0, false).await,
        "1134",
        "the holder after the transfer"
    );
    assert_eq!(
        balance(1, true).await,
        "100",
        "the recipient's pending after the transfer"
    );

    // the same payer names account 2 as the payment's second auditor: shown, confirmed, landed, then read by it from the token's state
    let head: u64 = cast(&["block-number", "--rpc-url", rpc]).parse().unwrap();
    let mut r = ZetherTransferMulti {
        seed: seed.clone(),
        account: 0,
        chain: "anvil".into(),
        token: token.clone(),
        batch: "1".into(),
        recipients: vec![ZetherLeg {
            to_ua: ua1.clone(),
            amount: "34".into(),
        }],
        decoys: 0,
        decoy_fee: "0".into(),
        ua_signer_gas: 0,
        valid_until_block: head + 1000,
        envelope: env(),
        table_bits: None,
        bound_bits: None,
        auditor: None,
        auditor_of: None,
        auditor_check: 0,
        rebuilds: None,
        second_auditor: Some(ZetherSecondAuditor {
            ua: ua2.clone(),
            pay_id: Some(format!("0x{}", "5a".repeat(32))),
            confirm: None,
        }),
    };
    let v = conf.zether_transfer_second_auditor_review(r.clone(), false);
    let v = v.await.unwrap();
    r.second_auditor.as_mut().unwrap().confirm = Some(v.confirm);
    let p = conf.prepare_zether_transfer_multi(r).await.unwrap();
    assert_eq!(p.entry(), "mtxConfidentialTransferSecondAuditor");
    let s = run(p, 14_000_000).await;
    assert!(matches!(s, OpState::Landed { .. }), "with C: {s:?}");
    assert_eq!(balance(0, false).await, "1100");
    let all = ZetherSecondAuditorListRequest {
        chain: "anvil".into(),
        token: token.clone(),
        ua: ua2,
        from: 0,
    };
    let all = conf.zether_second_auditor_list(all).await.unwrap();
    assert_eq!((all.entries.len(), all.refused.len()), (1, 0));
    let one = ZetherSecondAuditorReadRequest {
        seed: seed.clone(),
        account: 2,
        chain: "anvil".into(),
        token: token.clone(),
        entry_ref: all.entries[0].entry_ref.clone(),
        table_bits: None,
        bound_bits: None,
    };
    let one = conf.zether_second_auditor_read(one).await.unwrap();
    let leg = ZetherAuditLeg {
        to: ZetherAuditPaid::Account { ua: ua1 },
        amount: Some("34".into()),
    };
    assert_eq!(one.legs, [leg]);
    assert_eq!(one.payer.unwrap().ua, ua0);
    assert_eq!(one.pay_id, format!("0x{}", "5a".repeat(32)));
}

/// OPL-0005 on `anvil`: with the mempool held (`evm_setAutomine`), `the_second_proof_would_be_stale` and
/// `a_shield_to_the_own_ua_runs_beside_a_held_debit`. A debit waits: another is `LaneCommitted`. A second SDK of the same seed over an
/// empty store has no row of it and proves over the same state, and the token refuses that one (`StaleSendCounter`): what the hold
/// prevents, and what it cannot see (5). A shield to the account's own UA is prepared beside a waiting debit, and a debit beside a
/// waiting shield: both land, in either order.
#[cfg(all(feature = "zether", feature = "account"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs anvil, forge, cast and smartcontracts/evm/lib (gate sdk-e2e)"]
async fn e2e_zether_hold_on_anvil() {
    use scaas_sdk::confidential::{ZetherRollOver, ZetherShield, ZetherTransfer};
    let (_anvil, rpc) = anvil().await;
    let rpc = rpc.as_str();
    let (chain_profile, token) = zether_on(rpc);
    let (sdk, seed) = sdk_on(chain_profile.clone()).await;
    let (other, other_seed) = sdk_on(chain_profile).await;
    let ua0 = register_with_sdk(&sdk, &seed, 0x0141, 0, false).await;
    let ua1 = register_with_sdk(&sdk, &seed, 0x0141, 1, false).await;
    let automine = |on: bool| {
        cast(&["rpc", "evm_setAutomine", &on.to_string(), "--rpc-url", rpc]);
    };
    let mine = || {
        cast(&["rpc", "evm_mine", "--rpc-url", rpc]);
    };
    let env = || Envelope {
        valid_until: now() + 600,
        mode: 0,
        relayer: None,
        fee: "0".into(),
        fee_recipient: None,
    };
    let payer = |seed: &str| KeyRef::Native {
        seed: seed.into(),
        network: "evm".into(),
        index: 0,
    };
    let send = |sdk: &Arc<Sdk>, seed: &str, p: Arc<scaas_sdk::op::Prepared>, gas: u64| {
        let (op, payer) = (sdk.op(), payer(seed));
        async move {
            let path = SubmitPath::SelfRelay { payer };
            let q = op.quote_with_gas(p.clone(), path, gas).await.unwrap();
            op.submit(p, q).await.unwrap()
        }
    };
    let cf = sdk.confidential();
    let shield = || {
        cf.prepare_zether_shield(ZetherShield {
            signer: payer(&seed),
            chain: "anvil".into(),
            token: token.clone(),
            batch: "1".into(),
            to_ua: ua0.clone(),
            amount: "1000".into(),
            envelope: env(),
        })
    };
    let head: u64 = cast(&["block-number", "--rpc-url", rpc]).parse().unwrap();
    let debit = |sdk: &Arc<Sdk>, seed: &str, batch: &str| {
        let r = ZetherTransfer {
            seed: seed.into(),
            account: 0,
            chain: "anvil".into(),
            token: token.clone(),
            batch: batch.into(),
            to_ua: ua1.clone(),
            amount: "100".into(),
            valid_until_block: head + 1000,
            envelope: env(),
            table_bits: None,
            bound_bits: None,
            auditor: None,
            auditor_of: None,
            auditor_check: 0,
            rebuilds: None,
        };
        let conf = sdk.confidential();
        async move { conf.prepare_zether_transfer(r).await }
    };
    let landed = |op: String| {
        let sdk = sdk.clone();
        async move {
            let s = follow(&sdk, op).await;
            assert!(matches!(s, OpState::Landed { .. }), "{s:?}");
        }
    };
    let waits = |n: &'static str| async move {
        for _ in 0..60 {
            let pool = cast(&["rpc", "txpool_status", "--rpc-url", rpc]);
            let pool: serde_json::Value = serde_json::from_str(&pool).unwrap();
            if pool["pending"] == n {
                return;
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
        panic!("never {n} in the pool");
    };
    landed(send(&sdk, &seed, shield().await.unwrap(), 1_000_000).await).await;
    let p = cf.prepare_zether_roll_over(ZetherRollOver {
        signer: payer(&seed),
        chain: "anvil".into(),
        token: token.clone(),
        batch: "1".into(),
        ua: ua0.clone(),
        n: "1".into(),
        envelope: env(),
    });
    landed(send(&sdk, &seed, p.await.unwrap(), 1_000_000).await).await;

    // a debit waits, the shield is prepared beside it and lands after it
    automine(false);
    let first = send(
        &sdk,
        &seed,
        debit(&sdk, &seed, "1").await.unwrap(),
        9_000_000,
    )
    .await;
    waits("0x1").await;
    for batch in ["1", "2"] {
        let e = debit(&sdk, &seed, batch).await.err().map(|e| e.code());
        assert_eq!(e, Some("LaneCommitted"), "{batch}");
    }
    let stale = debit(&other, &other_seed, "2").await.unwrap();
    let second = send(&sdk, &seed, shield().await.unwrap(), 1_000_000).await;
    waits("0x2").await;
    mine();
    landed(first).await;
    landed(second).await;
    automine(true);
    let op = send(&other, &other_seed, stale, 9_000_000).await;
    let mut why = None;
    for _ in 0..60 {
        why = other.op().refusal(op.clone()).await.unwrap();
        if why.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    let sel = cast(&["sig", "StaleSendCounter(uint256,uint256)"]);
    let why = why.expect("refused");
    assert!(
        why.contains("StaleSendCounter") || why.contains(sel.trim_start_matches("0x")),
        "{why}"
    );

    // the shield waits, the debit is prepared beside it and lands after it
    automine(false);
    let first = send(&sdk, &seed, shield().await.unwrap(), 1_000_000).await;
    waits("0x1").await;
    let second = debit(&sdk, &seed, "1").await.unwrap();
    let second = send(&sdk, &seed, second, 9_000_000).await;
    waits("0x2").await;
    mine();
    landed(first).await;
    landed(second).await;
}

/// Plan T13's e2e (spec §7): the seed's `fndsa512` UA (a PQ kind) with its KEM key registered through the SDK on `anvil`'s
/// registry, self-relayed by the seed's EVM key, each write followed to `Landed` by its record; the registry then holds the
/// UA and its KEM key.
#[cfg(feature = "account")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs anvil, forge, cast and smartcontracts/evm/lib (gate sdk-e2e)"]
async fn e2e_register_pq_kind_on_anvil() {
    const FNDSA512: u16 = 0x0132;
    let (_anvil, rpc) = anvil().await;
    let rpc = rpc.as_str();
    let port = rpc.rsplit(':').next().unwrap();
    funded_holder(rpc);
    let dep = deploy(rpc, &format!("local-31337-{port}-testnet"), &[]);
    let registry = dep["ua_registry"].as_str().unwrap().to_ascii_lowercase();
    assert_eq!(
        cast(&[
            "call",
            "--rpc-url",
            rpc,
            &registry,
            "kindEnabled(uint16)(bool)",
            &FNDSA512.to_string()
        ]),
        "true",
        "fndsa512 enabled on this registry"
    );
    let (sdk, seed) = sdk_on(registry_profile(rpc, &registry, Some(1 << 24))).await;
    let ua = register_with_sdk(&sdk, &seed, FNDSA512, 0, true).await;
    let acc = sdk.account();
    let r = acc.registration_of("anvil".into(), ua).await.unwrap();
    assert!(r.registered && r.kem_stored, "{r:?}");
}

/// The chain profile of `anvil` at `rpc` with `registry` and the per-transaction cap `cap`.
fn registry_profile(rpc: &str, registry: &str, cap: Option<u64>) -> ChainProfile {
    ChainProfile {
        key: "anvil".into(),
        family: Family::Evm,
        chain_id: Some(31337),
        chain_uid: chain_uid_at(rpc),
        rpc: vec![endpoint(rpc)],
        rpc_policy: scaas_rpc::Policy::Failover,
        gateways: vec![],
        registry: Some(registry.into()),
        factory: None,
        router: None,
        finality: Finality::Depth(0),
        tx_gas_cap: cap,
        tokens: vec![],
        gas: GasRows::default(),
        max_valid_secs: None,
        verifiers: vec![],
        verifier_policy: scaas_rpc::Policy::Failover,
        #[cfg(feature = "pqz")]
        pqz_signers: vec![],
        gas_opt_in: vec!["reference".into()],
        dexes: vec![],
        wrappers: vec![],
        l1_fee: None,
        pinned_reads: true,
        #[cfg(feature = "zether-anon")]
        zether_pool: None,
        disabled_kinds: vec![],
        family_params: None,
    }
}

/// Owner 2026-11-19, S2 (spec §7): an `fndsa512` UA with its PQZ key on a chain profile whose per-transaction cap is one gas under the full
/// registration's regular figure (the gas table's: a review quotes by it alone) splits into the registration without
/// `pqzPop`, then `storePqzPop`; each lands by its record, and the registry then shows the proof stored (`pqz_pop_stored`),
/// whether a PoP verifier proved it or not.
#[cfg(feature = "pqz")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs anvil, forge, cast and smartcontracts/evm/lib (gate sdk-e2e)"]
async fn e2e_pqz_pop_split_stored_on_anvil() {
    use scaas_sdk::account::{Register, RegisterAttrs};
    const FNDSA512: u16 = 0x0132;
    let (_anvil, rpc) = anvil().await;
    let rpc = rpc.as_str();
    let port = rpc.rsplit(':').next().unwrap();
    funded_holder(rpc);
    let dep = deploy(rpc, &format!("local-31337-{port}-testnet"), &[]);
    let registry = dep["ua_registry"].as_str().unwrap().to_ascii_lowercase();
    let req = |seed: &str| Register {
        key: KeyRef::Ua {
            seed: seed.into(),
            kind: FNDSA512,
            account: 0,
            index: 0,
        },
        chain: "anvil".into(),
        attrs: RegisterAttrs {
            pqz_key: true,
            kem: false,
            payment_kem: scaas_sdk::account::PaymentKemAttrs::NONE,
        },
        payer: KeyRef::Native {
            seed: seed.into(),
            network: "evm".into(),
            index: 0,
        },
    };
    // the full call, unsplit under no cap of the chain profile, and the regular gas of its figure
    let (sdk, seed) = sdk_on(registry_profile(rpc, &registry, None)).await;
    let full = sdk.account().review_register(req(&seed)).await.unwrap();
    let full = full.writes();
    assert_eq!(full.len(), 1, "no cap: one call");
    let cap = full[0].gas.regular_gas.unwrap() - 1;
    let (sdk, seed) = sdk_on(registry_profile(rpc, &registry, Some(cap))).await;
    let acc = sdk.account();
    let writes = reviewed_and_signed(&acc, req(&seed)).await.unwrap();
    let entries: Vec<_> = writes.iter().map(|w| w.entry()).collect();
    assert_eq!(
        entries.len(),
        2,
        "split under the full call's regular gas: {entries:?}"
    );
    assert_eq!(entries[1], "storePqzPop");
    let ua = writes[0].ua();
    for w in writes {
        let q = acc
            .quote_registry_write(w.clone())
            .await
            .unwrap()
            .expect("not stored yet");
        let op = acc.submit_registry_write(w.clone(), q).await.unwrap();
        let s = follow(&sdk, op).await;
        assert!(matches!(s, OpState::Landed { .. }), "{}: {s:?}", w.entry());
    }
    let r = acc.registration_of("anvil".into(), ua).await.unwrap();
    assert!(r.registered && r.pqz_pop_stored, "{r:?}");
}

/// Plan T13b's positive control (spec §7.1, §18 "Sponsored registration"): on `anvil` with the demo token held by the seed's
/// EVM key, a pay to an unregistered derived UA is `ReceiverUnregistered`; the receiver's SDK makes its blob, the sender's SDK
/// checks it, submits it paying the gas and follows it to `Landed`; only then the pay is prepared, and it lands.
#[cfg(feature = "account")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs anvil, forge, cast and smartcontracts/evm/lib (gate sdk-e2e)"]
async fn e2e_sponsored_registration_then_pay_on_anvil() {
    use scaas_sdk::account::RegisterAttrs;
    const ED25519: u16 = 0x0102;
    let (_anvil, rpc) = anvil().await;
    let rpc = rpc.as_str();
    let port = rpc.rsplit(':').next().unwrap();
    let holder = funded_holder(rpc);
    let dep = deploy(
        rpc,
        &format!("local-31337-{port}-testnet"),
        &[("DEMO_SUPPLY", "1000000000000"), ("DEMO_HOLDER", &holder)],
    );
    let token = dep["demo_token"].as_str().unwrap().to_ascii_lowercase();
    let registry = dep["ua_registry"].as_str().unwrap().to_ascii_lowercase();
    let uid = chain_uid_at(rpc);
    let chain_profile = ChainProfile {
        key: "anvil".into(),
        family: Family::Evm,
        chain_id: Some(31337),
        chain_uid: uid,
        rpc: vec![endpoint(rpc)],
        rpc_policy: scaas_rpc::Policy::Failover,
        gateways: vec![],
        registry: Some(registry),
        factory: None,
        router: None,
        finality: Finality::Depth(0),
        tx_gas_cap: Some(1 << 24),
        tokens: vec![ListedToken {
            address: token.clone(),
            symbol: "DEMO".into(),
            decimals: 0,
        }],
        gas: with_tx(GasRows {
            base: vec![GasBase {
                variant: None,
                per_item_also: None,
                entry: "mtxPay".into(),
                kind: "token".into(),
                fresh: true,
                gas: 400_000,
                per_byte: None,
                save: None,
                fee_extra: None,
                ua_extra: None,
                per_item: None,
                regular: None,
            }],
            verify: vec![GasVerify {
                line: Default::default(),
                signer: 0,
                gas: 0,
                sig_bytes: 0,
                margin: 0,
                per_item: None,
            }],
        }),
        max_valid_secs: None,
        verifiers: vec![],
        verifier_policy: scaas_rpc::Policy::Failover,
        #[cfg(feature = "pqz")]
        pqz_signers: vec![],
        gas_opt_in: vec!["reference".into()],
        dexes: vec![],
        wrappers: vec![],
        l1_fee: None,
        pinned_reads: true,
        #[cfg(feature = "zether-anon")]
        zether_pool: None,
        disabled_kinds: vec![],
        family_params: None,
    };
    // the receiver's app and the sender's app: two SDKs (the same test seed, roles apart)
    let (receiver, rseed) = sdk_on(chain_profile.clone()).await;
    let (sender, sseed) = sdk_on(chain_profile).await;
    let blob = receiver
        .account()
        .registration_blob(
            KeyRef::Ua {
                seed: rseed,
                kind: ED25519,
                account: 7,
                index: 0,
            },
            RegisterAttrs::default(),
        )
        .await
        .unwrap();
    // passed out of band as its JSON text, read back on the sender's side
    let blob = scaas_sdk::account::RegistrationBlob::from_json(&blob.to_json().unwrap()).unwrap();
    let to = blob.ua.clone();
    let payer = KeyRef::Native {
        seed: sseed,
        network: "evm".into(),
        index: 0,
    };
    let pay = || Pay {
        signer: payer.clone(),
        chain: "anvil".into(),
        token: token.clone(),
        to: to.clone(),
        value: "1000".into(),
        meta: PayMeta {
            salt: None,
            pay_no: Some("01890a5d-ac96-774b-bcce-b302099a8058".into()),
            save: false,
            body: PayBody::Note {
                note: "sponsored".into(),
            },
        },
        envelope: Envelope {
            valid_until: now() + 600,
            mode: 0,
            relayer: None,
            fee: "0".into(),
            fee_recipient: None,
        },
    };
    assert_eq!(
        sender
            .wallet()
            .prepare_pay(pay())
            .await
            .err()
            .map(|e| e.code()),
        Some("ReceiverUnregistered")
    );
    let acc = sender.account();
    let writes = acc
        .prepare_submit_registration(blob, "anvil".into(), to.clone(), payer.clone())
        .await
        .unwrap();
    assert_eq!(writes.len(), 1);
    for w in writes {
        let q = acc
            .quote_registry_write(w.clone())
            .await
            .unwrap()
            .expect("not stored yet");
        let op = acc.submit_registry_write(w, q).await.unwrap();
        let s = follow(&sender, op).await;
        assert!(matches!(s, OpState::Landed { .. }), "registration: {s:?}");
    }
    let p = sender.wallet().prepare_pay(pay()).await.unwrap();
    let q = sender
        .op()
        .quote(p.clone(), SubmitPath::SelfRelay { payer })
        .await
        .unwrap();
    let op = sender.op().submit(p, q).await.unwrap();
    let s = follow(&sender, op).await;
    assert!(matches!(s, OpState::Landed { .. }), "pay: {s:?}");
}

// --- plan T13: SmartKeyAccount and guardian recovery ---

/// The chain profile of `anvil` at `rpc` with measured gas figures of the account's entries (the table has no `account` rows),
/// rounded up.
fn account_profile(rpc: &str) -> ChainProfile {
    let row = |entry: &str, fresh: bool| GasBase {
        variant: None,
        per_item_also: None,
        entry: entry.into(),
        kind: "account".into(),
        fresh,
        gas: 600_000,
        per_byte: None,
        save: None,
        fee_extra: None,
        ua_extra: None,
        per_item: None,
        regular: None,
    };
    ChainProfile {
        key: "anvil".into(),
        family: Family::Evm,
        chain_id: Some(31337),
        chain_uid: chain_uid_at(rpc),
        rpc: vec![endpoint(rpc)],
        rpc_policy: scaas_rpc::Policy::Failover,
        gateways: vec![],
        registry: None,
        factory: None,
        router: None,
        finality: Finality::Depth(0),
        tx_gas_cap: Some(1 << 24),
        tokens: vec![],
        gas: with_tx(GasRows {
            base: [true, false]
                .iter()
                .flat_map(|&f| [row("mtxAddKey", f), row("mtxExecute", f)])
                .collect(),
            verify: vec![GasVerify {
                line: Default::default(),
                signer: 0,
                gas: 0,
                sig_bytes: 0,
                margin: 0,
                per_item: None,
            }],
        }),
        max_valid_secs: None,
        verifiers: vec![],
        verifier_policy: scaas_rpc::Policy::Failover,
        #[cfg(feature = "pqz")]
        pqz_signers: vec![],
        gas_opt_in: vec!["reference".into()],
        dexes: vec![],
        wrappers: vec![],
        l1_fee: None,
        pinned_reads: true,
        #[cfg(feature = "zether-anon")]
        zether_pool: None,
        disabled_kinds: vec![],
        family_params: None,
    }
}

/// A `SmartKeyAccount` of the seed's EVM key `index` (its first key, secp256k1) and `guardian`, deployed through `factory`
/// by the SDK (`prepare_smart_deploy`, sent by the seed's EVM key 0); its address, checked against the SDK's counterfactual
/// one.
async fn deploy_account(
    sdk: &Arc<Sdk>,
    seed: &str,
    rpc: &str,
    factory: &str,
    index: u32,
    guardian: &str,
) -> String {
    use scaas_sdk::account::{smart_account_address, SubjectKeyArgs};
    let key = Wallet::from_mnemonic(REPO, "")
        .unwrap()
        .native_key(Network::Evm, index, None)
        .unwrap()
        .address()
        .unwrap();
    let first = SubjectKeyArgs::secp256k1(&key).unwrap();
    let implementation = cast(&[
        "call",
        factory,
        "IMPLEMENTATION()(address)",
        "--rpc-url",
        rpc,
    ]);
    let predicted = smart_account_address(factory, &implementation, &first, guardian).unwrap();
    let q = sdk
        .account()
        .prepare_smart_deploy(
            key0(seed),
            "anvil".into(),
            factory.into(),
            first,
            guardian.into(),
        )
        .await
        .unwrap();
    let op = sdk.wallet().submit_native_send(q).await.unwrap();
    let s = follow(sdk, op).await;
    assert!(matches!(s, OpState::Landed { .. }), "deploy: {s:?}");
    assert_ne!(
        cast(&["code", &predicted, "--rpc-url", rpc]),
        "0x",
        "deployed at the SDK's address"
    );
    predicted
}

fn smart_op(seed: &str, index: u32, account: &str) -> scaas_sdk::account::SmartOp {
    scaas_sdk::account::SmartOp {
        signer: KeyRef::Native {
            seed: seed.into(),
            network: "evm".into(),
            index,
        },
        key_index: None,
        chain: "anvil".into(),
        account: account.into(),
        batch: "1".into(),
        envelope: Envelope {
            valid_until: now() + 600,
            mode: 0,
            relayer: None,
            fee: "0".into(),
            fee_recipient: None,
        },
    }
}

/// The seed's EVM key 0.
fn key0(seed: &str) -> KeyRef {
    KeyRef::Native {
        seed: seed.into(),
        network: "evm".into(),
        index: 0,
    }
}

/// `p` quoted for a self-relay by the seed's EVM key 0, submitted and followed to its end.
async fn self_relay(sdk: &Arc<Sdk>, seed: &str, p: Arc<scaas_sdk::op::Prepared>) -> OpState {
    let payer = KeyRef::Native {
        seed: seed.into(),
        network: "evm".into(),
        index: 0,
    };
    let path = SubmitPath::SelfRelay { payer };
    // `mtxExecute`: the app's figure is the inner call's, added to the rows (owner 2026-11-19, ruling 5)
    let q = if p.entry() == "mtxExecute" {
        sdk.op().quote_with_gas(p.clone(), path, 100_000).await
    } else {
        sdk.op().quote(p.clone(), path).await
    }
    .unwrap();
    let op = sdk.op().submit(p, q).await.unwrap();
    follow(sdk, op).await
}

/// Plan T13 `smart_account_add_key_self_relay`: the account of the seed's EVM key 0 (deployed at the SDK's counterfactual
/// address) adds a second key by its own `AddKey`, signed by key 0 and self-relayed by the same key's address; `Landed`, and
/// the account holds two keys.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs anvil, forge, cast and smartcontracts/evm/lib (gate sdk-e2e)"]
async fn smart_account_add_key_self_relay() {
    use scaas_sdk::account::SubjectKeyArgs;
    let (_anvil, rpc) = anvil().await;
    let rpc = rpc.as_str();
    let port = rpc.rsplit(':').next().unwrap();
    funded_holder(rpc);
    let dep = deploy(rpc, &format!("local-31337-{port}-testnet"), &[]);
    let factory = dep["smart_key_account_factory"]
        .as_str()
        .unwrap()
        .to_string();
    let (sdk, seed) = sdk_on(account_profile(rpc)).await;
    let account = deploy_account(
        &sdk,
        &seed,
        rpc,
        &factory,
        0,
        "0x0000000000000000000000000000000000000000",
    )
    .await;
    assert_eq!(
        cast(&["call", &account, "keyCount()(uint256)", "--rpc-url", rpc]),
        "1"
    );
    let new_key = SubjectKeyArgs::secp256k1("0x00000000000000000000000000000000000000bb").unwrap();
    let p = sdk
        .account()
        .prepare_smart_add_key(smart_op(&seed, 0, &account), new_key)
        .await
        .unwrap();
    assert_eq!(p.entry(), "mtxAddKey");
    let s = self_relay(&sdk, &seed, p).await;
    assert!(matches!(s, OpState::Landed { .. }), "{s:?}");
    assert_eq!(
        cast(&["call", &account, "keyCount()(uint256)", "--rpc-url", rpc]),
        "2"
    );
    // another key signs (owner 2026-11-19, S3): the seed's EVM key 2 added at index 2, an `AddKey` it signs with the
    // index read from the account; a key the account does not hold is `SignerNotAccountKey` (P2)
    let key2 = Wallet::from_mnemonic(REPO, "")
        .unwrap()
        .native_key(Network::Evm, 2, None)
        .unwrap()
        .address()
        .unwrap();
    let p = sdk
        .account()
        .prepare_smart_add_key(
            smart_op(&seed, 0, &account),
            SubjectKeyArgs::secp256k1(&key2).unwrap(),
        )
        .await
        .unwrap();
    assert!(matches!(
        self_relay(&sdk, &seed, p).await,
        OpState::Landed { .. }
    ));
    let third = SubjectKeyArgs::secp256k1("0x00000000000000000000000000000000000000cc").unwrap();
    let refused = sdk
        .account()
        .prepare_smart_add_key(smart_op(&seed, 3, &account), third.clone())
        .await;
    assert_eq!(
        refused.err().map(|e| e.code()),
        Some("SignerNotAccountKey"),
        "not a key of the account"
    );
    let p = sdk
        .account()
        .prepare_smart_add_key(smart_op(&seed, 2, &account), third)
        .await
        .unwrap();
    let s = self_relay(&sdk, &seed, p).await;
    assert!(
        matches!(s, OpState::Landed { .. }),
        "signed by key index 2: {s:?}"
    );
    assert_eq!(
        cast(&["call", &account, "keyCount()(uint256)", "--rpc-url", rpc]),
        "4"
    );
}

/// Plan T13 `guardian_recovery_via_execute`: account A (the seed's EVM key 0) names the guardian `SmartKeyAccount` G (EVM key
/// 1); G's `Execute` of the decoded `initiateRecovery(newKey)` on A, signed by key 1 and self-relayed by key 0, lands and
/// starts the clock; `completeRecovery` is refused before the two days, passes after an `anvil` time warp, and A holds the
/// new key.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs anvil, forge, cast and smartcontracts/evm/lib (gate sdk-e2e)"]
async fn guardian_recovery_via_execute() {
    use scaas_sdk::account::SubjectKeyArgs;
    let (_anvil, rpc) = anvil().await;
    let rpc = rpc.as_str();
    let port = rpc.rsplit(':').next().unwrap();
    funded_holder(rpc);
    let dep = deploy(rpc, &format!("local-31337-{port}-testnet"), &[]);
    let factory = dep["smart_key_account_factory"]
        .as_str()
        .unwrap()
        .to_string();
    let (sdk, seed) = sdk_on(account_profile(rpc)).await;
    let guardian = deploy_account(
        &sdk,
        &seed,
        rpc,
        &factory,
        1,
        "0x0000000000000000000000000000000000000000",
    )
    .await;
    let account = deploy_account(&sdk, &seed, rpc, &factory, 0, &guardian).await;
    let new_key = SubjectKeyArgs::secp256k1("0x00000000000000000000000000000000000000dd").unwrap();
    let p = sdk
        .account()
        .prepare_initiate_recovery(
            smart_op(&seed, 1, &guardian),
            account.clone(),
            new_key.clone(),
        )
        .await
        .unwrap();
    assert_eq!(p.entry(), "mtxExecute");
    let s = self_relay(&sdk, &seed, p).await;
    assert!(matches!(s, OpState::Landed { .. }), "{s:?}");
    let pending = cast(&[
        "call",
        &account,
        "pendingRecovery()(bytes32)",
        "--rpc-url",
        rpc,
    ]);
    assert_ne!(
        pending,
        format!("0x{}", "00".repeat(32)),
        "the recovery started"
    );
    // `completeRecovery` through the SDK, sent by the seed's EVM key 0 (anyone may)
    let acc = sdk.account();
    let complete = || {
        acc.prepare_complete_recovery(
            key0(&seed),
            "anvil".into(),
            account.clone(),
            new_key.clone(),
        )
    };
    assert!(
        complete().await.is_err(),
        "refused before RECOVERY_DELAY: its simulation reverts"
    );
    cast(&["rpc", "--rpc-url", rpc, "evm_increaseTime", "172801"]);
    cast(&["rpc", "--rpc-url", rpc, "evm_mine"]);
    let op = sdk
        .wallet()
        .submit_native_send(complete().await.unwrap())
        .await
        .unwrap();
    let s = follow(&sdk, op).await;
    assert!(
        matches!(s, OpState::Landed { .. }),
        "after the two days, by anyone: {s:?}"
    );
    assert_eq!(
        cast(&["call", &account, "keyCount()(uint256)", "--rpc-url", rpc]),
        "2"
    );
}

// --- plan T13: msig ---

/// A registry write's quote, submit and follow to `Landed`.
#[cfg(feature = "account")]
async fn land_write(sdk: &Arc<Sdk>, w: Arc<scaas_sdk::account::RegistryWrite>) {
    let acc = sdk.account();
    let q = acc
        .quote_registry_write(w.clone())
        .await
        .unwrap()
        .expect("not stored yet");
    let op = acc.submit_registry_write(w.clone(), q).await.unwrap();
    let s = follow(sdk, op).await;
    assert!(matches!(s, OpState::Landed { .. }), "{}: {s:?}", w.entry());
}

/// Plan T13 `msig` on `anvil` (CTR-UA-0037, CTR-UA-0044): three ed25519 UAs of the seed registered, then a 2-of-3 `msig` over
/// them (`registerMsig`, classical: an empty `pop`), not active until two slots accept (`acceptMembership`, each landed by its
/// bit); the holder pays the `msig` 1000 of the demo token, the `msig` transfers 100 signed by its two accepted slots
/// (`KeyRef::Msig`, self-relayed by the seed's EVM key, landed by the token's event), then `updateMsig` disables the third slot
/// (version 1, landed by the registry's counter).
#[cfg(feature = "account")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs anvil, forge, cast and smartcontracts/evm/lib (gate sdk-e2e)"]
async fn e2e_msig_register_accept_transfer_update_on_anvil() {
    use scaas_sdk::account::{
        msig_structure, AcceptMembership, MsigMemberArgs, MsigRegister, UpdateMsig,
    };
    use scaas_sdk::op::MsigSlot;
    use scaas_sdk::wallet::Transfer;
    const ED25519: u16 = 0x0102;
    let (_anvil, rpc) = anvil().await;
    let rpc = rpc.as_str();
    let port = rpc.rsplit(':').next().unwrap();
    let holder = funded_holder(rpc);
    let dep = deploy(
        rpc,
        &format!("local-31337-{port}-testnet"),
        &[("DEMO_SUPPLY", "1000000000000"), ("DEMO_HOLDER", &holder)],
    );
    let token = dep["demo_token"].as_str().unwrap().to_ascii_lowercase();
    let registry = dep["ua_registry"].as_str().unwrap().to_ascii_lowercase();
    let mut chain_profile = registry_profile(rpc, &registry, Some(1 << 24));
    chain_profile.tokens = vec![ListedToken {
        address: token.clone(),
        symbol: "DEMO".into(),
        decimals: 0,
    }];
    // measured figures of this chain, rounded up
    let base = |entry: &str, fresh: bool| GasBase {
        variant: None,
        per_item_also: None,
        entry: entry.into(),
        kind: "token".into(),
        fresh,
        gas: 500_000,
        per_byte: None,
        save: None,
        fee_extra: None,
        ua_extra: None,
        per_item: None,
        regular: None,
    };
    chain_profile.gas = with_tx(GasRows {
        base: [true, false]
            .iter()
            .flat_map(|&f| [base("mtxPay", f), base("mtxExecuteTransfer", f)])
            .collect(),
        verify: vec![
            GasVerify {
                line: Default::default(),
                signer: 0,
                gas: 0,
                sig_bytes: 0,
                margin: 0,
                per_item: None,
            },
            GasVerify {
                line: Default::default(),
                signer: 0x0120,
                gas: 300_000,
                sig_bytes: 0,
                margin: 0,
                per_item: None,
            },
        ],
    });
    let (sdk, seed) = sdk_on(chain_profile).await;
    let mut uas = vec![];
    for account in 20..23 {
        uas.push(register_with_sdk(&sdk, &seed, ED25519, account, false).await);
    }
    let key_of = |ua: &str| {
        let a = 20 + uas.iter().position(|u| u == ua).unwrap() as u32;
        KeyRef::Ua {
            seed: seed.clone(),
            kind: ED25519,
            account: a,
            index: 0,
        }
    };
    let s = msig_structure(
        uas.iter()
            .map(|u| MsigMemberArgs {
                kind: ED25519,
                id: u.clone(),
                weight: 1,
            })
            .collect(),
        2,
    )
    .unwrap();
    let ua = s.ua().unwrap();
    let acc = sdk.account();
    let ws = acc
        .prepare_msig_register(MsigRegister {
            chain: "anvil".into(),
            structure: s.clone(),
            slots: vec![],
            payer: key0(&seed),
        })
        .await
        .unwrap();
    assert_eq!(ws.len(), 1);
    land_write(&sdk, ws[0].clone()).await;
    assert!(
        !acc.msig_state("anvil".into(), ua.clone())
            .await
            .unwrap()
            .active,
        "no slot accepted yet"
    );
    let slot = |i: u16| MsigSlot::Member {
        index: i,
        key: key_of(&s.members[usize::from(i)].id),
    };
    for i in [0u16, 1] {
        let w = acc
            .prepare_accept_membership(AcceptMembership {
                chain: "anvil".into(),
                ua: ua.clone(),
                slot: slot(i),
                payer: key0(&seed),
            })
            .await
            .unwrap()
            .expect("not accepted yet");
        land_write(&sdk, w).await;
    }
    let st = acc.msig_state("anvil".into(), ua.clone()).await.unwrap();
    assert!(
        st.active && st.slots[0].accepted && st.slots[1].accepted && !st.slots[2].accepted,
        "{st:?}"
    );
    // the holder pays the msig, the msig transfers by slots 0 and 1
    let p = sdk
        .wallet()
        .prepare_pay(Pay {
            signer: key0(&seed),
            chain: "anvil".into(),
            token: token.clone(),
            to: ua.clone(),
            value: "1000".into(),
            meta: PayMeta {
                salt: None,
                pay_no: Some("01890a5d-ac96-774b-bcce-b302099a8059".into()),
                save: false,
                body: PayBody::Note {
                    note: "to the msig".into(),
                },
            },
            envelope: Envelope {
                valid_until: now() + 600,
                mode: 0,
                relayer: None,
                fee: "0".into(),
                fee_recipient: None,
            },
        })
        .await
        .unwrap();
    let s1 = self_relay(&sdk, &seed, p).await;
    assert!(matches!(s1, OpState::Landed { .. }), "pay: {s1:?}");
    let p = sdk
        .wallet()
        .prepare_transfer(Transfer {
            signer: KeyRef::Msig {
                ua: ua.clone(),
                slots: vec![slot(0), slot(1)],
            },
            chain: "anvil".into(),
            token: token.clone(),
            to: format!("0x{}{}", "00".repeat(12), "cafe".repeat(10)),
            value: "100".into(),
            batch: "1".into(),
            envelope: Envelope {
                valid_until: now() + 600,
                mode: 0,
                relayer: None,
                fee: "0".into(),
                fee_recipient: None,
            },
        })
        .await
        .unwrap();
    let s2 = self_relay(&sdk, &seed, p).await;
    assert!(
        matches!(s2, OpState::Landed { .. }),
        "msig transfer: {s2:?}"
    );
    // M1, `Op::member_sign` directly: slot 1 signs apart (its own device), slot 0 signs at submit with that `MemberSig` as a
    // `Signed` slot; both prepared from the same request (one `validUntil`), so one digest. Several local slots: `Argument`.
    let until = now() + 600;
    let wallet = sdk.wallet();
    let apart = |slots: Vec<MsigSlot>| {
        wallet.prepare_transfer(Transfer {
            signer: KeyRef::Msig {
                ua: ua.clone(),
                slots,
            },
            chain: "anvil".into(),
            token: token.clone(),
            to: format!("0x{}{}", "00".repeat(12), "cafe".repeat(10)),
            value: "50".into(),
            batch: "1".into(),
            envelope: Envelope {
                valid_until: until,
                mode: 0,
                relayer: None,
                fee: "0".into(),
                fee_recipient: None,
            },
        })
    };
    let two = apart(vec![slot(0), slot(1)]).await.unwrap();
    assert!(
        matches!(sdk.op().member_sign(two).await, Err(e) if e.code() == "Argument"),
        "one local slot only"
    );
    let member = sdk
        .op()
        .member_sign(apart(vec![slot(1)]).await.unwrap())
        .await
        .unwrap();
    let p = apart(vec![slot(0), MsigSlot::Signed { index: 1, member }])
        .await
        .unwrap();
    let s3 = self_relay(&sdk, &seed, p).await;
    assert!(
        matches!(s3, OpState::Landed { .. }),
        "msig transfer with a member signed apart: {s3:?}"
    );
    // `updateMsig`: the third slot disabled, signed by slots 0 and 1 of the stored structure
    let block: u64 = cast(&["block-number", "--rpc-url", rpc]).parse().unwrap();
    let plan = acc
        .prepare_update_msig(UpdateMsig {
            chain: "anvil".into(),
            ua: ua.clone(),
            structure: s.clone(),
            enabled: vec![0, 1],
            valid_until_block: block + 100,
            slots: vec![slot(0), slot(1)],
            payer: key0(&seed),
            verifier: false,
            family_without_update: false,
        })
        .await
        .unwrap();
    land_write(&sdk, plan.write).await;
    let st = acc.msig_state("anvil".into(), ua).await.unwrap();
    assert!(
        st.version == 1 && !st.slots[2].enabled && st.active,
        "{st:?}"
    );
}

/// Owner 2026-11-19, T1 (CTR-UA-0023 MD-3): on `anvil` the ML-DSA verifiers have no precompile, so the registry caches the
/// expanded key: the SDK's registration of the seed's mldsa65 UA is its two `cacheExpandedKey` parts, then `register`, each
/// landed by its record (`expandedKeyOf(ua)[p]`, `isRegistered`); a second preparation has nothing left to write.
#[cfg(feature = "account")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs anvil, forge, cast and smartcontracts/evm/lib (gate sdk-e2e)"]
async fn e2e_register_mldsa_cached_on_anvil() {
    use scaas_sdk::account::{Register, RegisterAttrs};
    const MLDSA65: u16 = 0x0131;
    let (_anvil, rpc) = anvil().await;
    let rpc = rpc.as_str();
    let port = rpc.rsplit(':').next().unwrap();
    funded_holder(rpc);
    let dep = deploy(rpc, &format!("local-31337-{port}-testnet"), &[]);
    let registry = dep["ua_registry"].as_str().unwrap().to_ascii_lowercase();
    assert_eq!(
        cast(&[
            "call",
            "--rpc-url",
            rpc,
            &registry,
            "kindEnabled(uint16)(bool)",
            &MLDSA65.to_string()
        ]),
        "true",
        "mldsa65 enabled on this registry"
    );
    // ARCH-POS-0033: the reference table's rows split the expanded-key parts' regular gas from their state gas (measured on the
    // registry's cached path, this chain's); without them the whole estimate is held as regular (`GasAboveTxCap` on anvil
    // 1.9.0, whose estimate counts EIP-8037's state gas)
    let mut chain_profile = registry_profile(rpc, &registry, Some(1 << 24));
    chain_profile.gas_opt_in = vec!["reference".into()];
    let (sdk, seed) = sdk_on(chain_profile).await;
    let acc = sdk.account();
    let req = || Register {
        key: KeyRef::Ua {
            seed: seed.clone(),
            kind: MLDSA65,
            account: 0,
            index: 0,
        },
        chain: "anvil".into(),
        attrs: RegisterAttrs {
            payment_kem: scaas_sdk::account::PaymentKemAttrs::NONE,
            ..Default::default()
        },
        payer: key0(&seed),
    };
    let writes = reviewed_and_signed(&acc, req()).await.unwrap();
    let entries: Vec<_> = writes.iter().map(|w| w.entry()).collect();
    assert_eq!(
        entries,
        ["cacheExpandedKey", "cacheExpandedKey", "register"]
    );
    let ua = writes[0].ua();
    for w in writes {
        land_write(&sdk, w).await;
    }
    let ek = cast(&[
        "call",
        "--rpc-url",
        rpc,
        &registry,
        "expandedKeyOf(bytes32)(address[3])",
        &ua,
    ]);
    assert_eq!(
        ek.matches("0x0000000000000000000000000000000000000000")
            .count(),
        1,
        "parts 0 and 1 stored: {ek}"
    );
    assert!(
        acc.registration_of("anvil".into(), ua)
            .await
            .unwrap()
            .registered
    );
    assert!(
        reviewed_and_signed(&acc, req()).await.unwrap().is_empty(),
        "nothing left to write"
    );
}

// --- owner 2026-11-19, T2: a passkey row registered ---

/// A test passkey on `scaas.example` over a fixed P-256 key: assertions with UP and UV, `r ‖ s` signatures; nothing else.
struct Passkey(p256::ecdsa::SigningKey);

impl Passkey {
    fn new() -> Self {
        Passkey(
            p256::ecdsa::SigningKey::from_slice(&scaas_ua::sha256(b"scaas-sdk.e2e.passkey"))
                .unwrap(),
        )
    }
}

#[async_trait::async_trait]
impl scaas_sdk::platform::Authenticator for Passkey {
    async fn create_passkey(
        &self,
        rp_id: String,
        _: String,
        _: Vec<Vec<u8>>,
    ) -> Result<scaas_sdk::platform::PasskeyCreated, scaas_sdk::platform::AuthError> {
        let xy = self.0.verifying_key().to_sec1_point(false).as_bytes()[1..].to_vec();
        Ok(scaas_sdk::platform::PasskeyCreated {
            credential_id: vec![7; 16],
            key_data: [xy, scaas_ua::sha256(rp_id.as_bytes()).to_vec()].concat(),
        })
    }
    async fn get_assertion(
        &self,
        req: scaas_sdk::platform::AssertionRequest,
        _: Arc<SecretBytes>,
    ) -> Result<scaas_sdk::platform::Assertion, scaas_sdk::platform::AuthError> {
        use p256::ecdsa::signature::hazmat::PrehashSigner;
        const A: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let mut challenge = String::new();
        for c in req.challenge.chunks(3) {
            let n = c
                .iter()
                .enumerate()
                .fold(0u32, |n, (i, x)| n | u32::from(*x) << (16 - 8 * i));
            (0..=c.len())
                .for_each(|i| challenge.push(A[(n >> (18 - 6 * i) & 63) as usize] as char));
        }
        let auth = [
            &scaas_ua::sha256(req.rp_id.as_bytes())[..],
            &[0x05],
            &1u32.to_be_bytes(),
        ]
        .concat();
        let cdj = format!(
            r#"{{"type":"webauthn.get","challenge":"{challenge}","origin":"https://{}"}}"#,
            req.rp_id
        )
        .into_bytes();
        let pre = scaas_ua::sha256(&[auth.as_slice(), &scaas_ua::sha256(&cdj)].concat());
        let sig: p256::ecdsa::Signature = self.0.sign_prehash(&pre).unwrap();
        Ok(scaas_sdk::platform::Assertion {
            credential_id: vec![7; 16],
            authenticator_data: auth,
            client_data_json: cdj,
            signature: sig.to_bytes().to_vec(),
            prf: false,
        })
    }
    async fn platform_secret(
        &self,
        _: String,
        _: Vec<u8>,
        _: String,
        _: Option<scaas_sdk::platform::KeyPolicy>,
        _: Arc<SecretBytes>,
    ) -> Result<(), scaas_sdk::platform::AuthError> {
        Err(scaas_sdk::platform::AuthError::Unavailable)
    }
    async fn p256_generate(
        &self,
        _: scaas_sdk::platform::KeyPolicy,
    ) -> Result<scaas_sdk::platform::SePublic, scaas_sdk::platform::AuthError> {
        Err(scaas_sdk::platform::AuthError::Unavailable)
    }
    async fn p256_sign(
        &self,
        _: String,
        _: Vec<u8>,
        _: String,
    ) -> Result<Vec<u8>, scaas_sdk::platform::AuthError> {
        Err(scaas_sdk::platform::AuthError::Unavailable)
    }
}

/// Owner 2026-11-19, T2: a passkey key row (`create_passkey_key`, the RP ID the SDK's config gives) registers on `anvil`
/// through the SDK: `registerWebAuthn` with the PoP the passkey answered, sent by the seed's EVM key, landed by
/// `isRegistered`; the registry then holds its `webAuthnKeyOf`.
#[cfg(feature = "account")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs anvil, forge, cast and smartcontracts/evm/lib (gate sdk-e2e)"]
async fn e2e_register_passkey_row_on_anvil() {
    use scaas_sdk::account::{CreatePasskeyKey, Register};
    let (_anvil, rpc) = anvil().await;
    let rpc = rpc.as_str();
    let port = rpc.rsplit(':').next().unwrap();
    funded_holder(rpc);
    let dep = deploy(rpc, &format!("local-31337-{port}-testnet"), &[]);
    let registry = dep["ua_registry"].as_str().unwrap().to_ascii_lowercase();
    let sdk = Sdk::open(SdkConfig {
        chain_profiles: vec![registry_profile(rpc, &registry, Some(1 << 24))],
        store: MemoryStore::new(),
        authenticator: Some(Arc::new(Passkey::new())),
        rp_id: Some("scaas.example".into()),
        runtime: RuntimeChoice::Adopt(tokio::runtime::Handle::current()),
        limits: Limits::default(),
        clock: None,
        gas_tables: vec![],
    })
    .await
    .unwrap();
    let seed = sdk
        .vault()
        .import_words(ImportWords {
            label: "main".into(),
            words: sec(REPO),
            vault_passphrase: sec(PASS),
        })
        .await
        .unwrap()
        .id;
    let acc = sdk.account();
    let key = acc
        .create_passkey_key(CreatePasskeyKey {
            seed: seed.clone(),
            name: "phone".into(),
        })
        .await
        .unwrap();
    let writes = reviewed_and_signed(
        &acc,
        Register {
            key,
            chain: "anvil".into(),
            attrs: scaas_sdk::account::RegisterAttrs {
                payment_kem: scaas_sdk::account::PaymentKemAttrs::NONE,
                ..Default::default()
            },
            payer: key0(&seed),
        },
    )
    .await
    .unwrap();
    assert_eq!(
        writes.iter().map(|w| w.entry()).collect::<Vec<_>>(),
        ["registerWebAuthn"]
    );
    let ua = writes[0].ua();
    land_write(&sdk, writes[0].clone()).await;
    assert!(
        acc.registration_of("anvil".into(), ua.clone())
            .await
            .unwrap()
            .registered
    );
    let k = cast(&[
        "call",
        "--rpc-url",
        rpc,
        &registry,
        "webAuthnKeyOf(bytes32)((bytes32,bytes32,bytes32))",
        &ua,
    ]);
    assert!(
        k.contains(&format!(
            "0x{}",
            alloy::hex::encode(scaas_ua::sha256(b"scaas.example"))
        )),
        "{k}"
    );
}

/// Plan T17 on `anvil`: the cancel of a SCaaS sell token's order, prepared by the SDK from the order's named fields
/// (`CancelUAOrder`, signed by the seed's EVM key as its native id), is the digest the demo token computes
/// (`cancelOrderDigest`), self-relayed and followed to `Landed`; the order is then closed on the token (`pulled`). The place
/// through a venue is the fake gateway's (`tests/dex.rs`): this e2e runs no node.
#[cfg(feature = "dex")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs anvil, forge, cast and smartcontracts/evm/lib (gate sdk-e2e)"]
async fn e2e_dex_cancel_order_on_anvil() {
    use scaas_sdk::dex::{CancelOrder, OrderTerms};
    let (_anvil, rpc) = anvil().await;
    let rpc = rpc.as_str();
    let port = rpc.rsplit(':').next().unwrap();
    let holder = funded_holder(rpc);
    let dep = deploy(
        rpc,
        &format!("local-31337-{port}-testnet"),
        &[("DEMO_SUPPLY", "1000000000000"), ("DEMO_HOLDER", &holder)],
    );
    let token = dep["demo_token"].as_str().unwrap().to_ascii_lowercase();
    let uid = chain_uid_at(rpc);
    let row = |entry: &str, fresh: bool| GasBase {
        variant: None,
        per_item_also: None,
        entry: entry.into(),
        kind: "token".into(),
        fresh,
        gas: 400_000,
        per_byte: None,
        save: None,
        fee_extra: None,
        ua_extra: None,
        per_item: None,
        regular: None,
    };
    let chain_profile = ChainProfile {
        key: "anvil".into(),
        family: Family::Evm,
        chain_id: Some(31337),
        chain_uid: uid,
        rpc: vec![endpoint(rpc)],
        rpc_policy: scaas_rpc::Policy::Failover,
        gateways: vec![],
        registry: None,
        factory: None,
        router: None,
        finality: Finality::Depth(0),
        tx_gas_cap: Some(1 << 24),
        tokens: vec![],
        // a figure for this chain (no table row for a native key's order cancel), rounded up
        gas: with_tx(GasRows {
            base: vec![row("mtxCancelOrder", true), row("mtxCancelOrder", false)],
            verify: vec![GasVerify {
                line: Default::default(),
                signer: 0,
                gas: 0,
                sig_bytes: 0,
                margin: 0,
                per_item: None,
            }],
        }),
        max_valid_secs: None,
        verifiers: vec![],
        verifier_policy: scaas_rpc::Policy::Failover,
        #[cfg(feature = "pqz")]
        pqz_signers: vec![],
        gas_opt_in: vec!["reference".into()],
        dexes: vec![],
        wrappers: vec![],
        l1_fee: None,
        pinned_reads: true,
        #[cfg(feature = "zether-anon")]
        zether_pool: None,
        disabled_kinds: vec![],
        family_params: None,
    };
    let (sdk, seed) = sdk_on(chain_profile).await;
    let key = KeyRef::Native {
        seed,
        network: "evm".into(),
        index: 0,
    };
    let from = format!("0x{}{}", "00".repeat(12), &holder.to_ascii_lowercase()[2..]);
    let dex = "0x00000000000000000000000000000000000d0e0d";
    let receive = "0x00000000000000000000000000000000000b0b0b";
    let valid = (now() + 600).to_string();
    let order = OrderTerms {
        from: from.clone(),
        receive_token: receive.into(),
        amount: "1000".into(),
        receive_amount: "2000".into(),
        min_fill: "1000".into(),
        fee: "3000".into(),
        relayer: "0x0000000000000000000000000000000000000000".into(),
        dex: dex.into(),
        destination: format!("0x{}", "00".repeat(32)),
        flags: 0,
        batch: "7".into(),
        nonce: "0".into(),
        valid_until: valid.clone(),
    };
    let tuple = format!(
        "({from},{receive},1000,2000,1000,3000,0x0000000000000000000000000000000000000000,{dex},0x{},0,7,0,{valid})",
        "00".repeat(32)
    );
    let ty = "(bytes32,address,uint256,uint256,uint256,uint256,address,address,bytes32,uint8,uint256,uint256,uint256)";
    let p = sdk
        .dex()
        .prepare_cancel_order(CancelOrder {
            signer: key.clone(),
            chain: "anvil".into(),
            sell_token: token.clone(),
            order,
        })
        .await
        .unwrap();
    let digest = cast(&[
        "call",
        &token,
        &format!("cancelOrderDigest({ty})(bytes32)"),
        &tuple,
        "--rpc-url",
        rpc,
    ]);
    assert_eq!(
        p.id(),
        digest,
        "the SDK's CancelUAOrder digest is the token's"
    );
    let h = cast(&[
        "call",
        &token,
        &format!("tradeOrderDigest({ty})(bytes32)"),
        &tuple,
        "--rpc-url",
        rpc,
    ]);
    let pulled = |h: &str| {
        cast(&[
            "call",
            &token,
            "pulled(bytes32)(uint256)",
            h,
            "--rpc-url",
            rpc,
        ])
    };
    assert_eq!(pulled(&h), "0", "open before the cancel");
    let q = sdk
        .op()
        .quote(p.clone(), SubmitPath::SelfRelay { payer: key })
        .await
        .unwrap();
    let op = sdk.op().submit(p, q).await.unwrap();
    let last = follow(&sdk, op).await;
    assert!(matches!(last, OpState::Landed { .. }), "{last:?}");
    assert_ne!(pulled(&h), "0", "closed on the token");
}

/// A local anvil with the contracts' own `script/Deploy.s.sol` deployed (the demo token held by the seed's EVM key 0, funded):
/// the node, its URL, the deploy book, the chain's `chain_uid` and that key's address (the bls-multi e2e's shape over
/// [`anvil`] and [`deploy`]: a port from the OS, one forge script at a time).
async fn deployed() -> (Anvil, String, serde_json::Value, String, String) {
    let (a, rpc) = anvil().await;
    let port = rpc.rsplit(':').next().unwrap().to_string();
    let holder = funded_holder(&rpc);
    let name = format!("local-31337-{port}-testnet");
    let dep = deploy(
        &rpc,
        &name,
        &[("DEMO_SUPPLY", "1000000000000"), ("DEMO_HOLDER", &holder)],
    );
    let uid = chain_uid_at(&rpc);
    (a, rpc, dep, uid, holder)
}

/// `op` followed to a terminal state (≤ 30 s): `Landed`.
async fn landed(sdk: &Arc<Sdk>, op: &str) {
    let mut last = None;
    for _ in 0..60 {
        let s = sdk.op().state(op.to_string()).await.unwrap();
        let ended = s.is_terminal();
        last = Some(s);
        if ended {
            break;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    let why = sdk.op().refusal(op.to_string()).await;
    assert!(
        matches!(last, Some(OpState::Landed { .. })),
        "{last:?}: {why:?}"
    );
}

/// Plan Task 17 (spec 2026-11-19-bls12381-multi §4, §5.4, §8.4), on anvil with the deploy's registry (0x0121 enabled where
/// EIP-2537 answers): a group of three of the seed's member keys (t = 2) registers by `registerBlsMulti` (every member's PoP
/// part, the quote by n from the reference table, a self-relay by the EVM key), receives a pay, and spends by a transfer on
/// ids that two members sign: partials collected, aggregated (minimal), self-relayed, `Landed`. Local only.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs anvil, forge, cast and smartcontracts/evm/lib (gate sdk-e2e)"]
async fn e2e_bls_multi_on_anvil() {
    let (_anvil, rpc, dep, uid, _) = deployed().await;
    let token = dep["demo_token"].as_str().unwrap().to_ascii_lowercase();
    let registry = dep["ua_registry"].as_str().unwrap().to_ascii_lowercase();
    let chain_profile = ChainProfile {
        key: "anvil".into(),
        family: Family::Evm,
        chain_id: Some(31337),
        chain_uid: uid,
        rpc: vec![endpoint(&rpc)],
        rpc_policy: scaas_rpc::Policy::Failover,
        gateways: vec![],
        registry: Some(registry.clone()),
        factory: None,
        router: None,
        finality: Finality::Depth(0),
        tx_gas_cap: Some(1 << 24),
        tokens: vec![ListedToken {
            address: token.clone(),
            symbol: "DEMO".into(),
            decimals: 0,
        }],
        // the reference table's rows: the registration, the native pay, the transfer and signer 289's verify row
        gas: with_tx(GasRows {
            base: vec![],
            verify: vec![],
        }),
        max_valid_secs: None,
        gas_opt_in: vec!["reference".into()],
        verifiers: vec![],
        verifier_policy: scaas_rpc::Policy::Failover,
        #[cfg(feature = "pqz")]
        pqz_signers: vec![],
        dexes: vec![],
        wrappers: vec![],
        l1_fee: None,
        pinned_reads: true,
        #[cfg(feature = "zether-anon")]
        zether_pool: None,
        disabled_kinds: vec![],
        family_params: None,
    };
    let sdk = Sdk::open(SdkConfig {
        chain_profiles: vec![chain_profile],
        store: MemoryStore::new(),
        authenticator: None,
        rp_id: None,
        runtime: RuntimeChoice::Adopt(tokio::runtime::Handle::current()),
        limits: Limits::default(),
        clock: None,
        gas_tables: vec![],
    })
    .await
    .unwrap();
    let seed = sdk
        .vault()
        .import_words(ImportWords {
            label: "main".into(),
            words: sec(REPO),
            vault_passphrase: sec(PASS),
        })
        .await
        .unwrap()
        .id;
    let payer = KeyRef::Native {
        seed: seed.clone(),
        network: "evm".into(),
        index: 0,
    };
    // the group: member keys ua_key(0x0121, a, 0), a = 0, 1, 2; t = 2
    let w = Wallet::from_mnemonic(REPO, "").unwrap();
    let keys: Vec<[u8; 256]> = (0..3)
        .map(|a| {
            w.ua_key(0x0121, a, 0)
                .unwrap()
                .key_data()
                .try_into()
                .unwrap()
        })
        .collect();
    let (d, _) = scaas_ua::bls_multi::build_key_data_unweighted(&keys, 2).unwrap();
    let ua = scaas_ua::bls_multi::ua_of(&d);
    let d = format!("0x{}", alloy::hex::encode(&d));
    let member = |account: u32| KeyRef::BlsMulti {
        seed: seed.clone(),
        account,
        index: 0,
        key_data: d.clone(),
    };
    let op = sdk.op();
    let pops: Vec<BlsMultiPart> = (0..3)
        .map(|a| op.bls_multi_pop_part(member(a)).unwrap())
        .collect();
    let q = op
        .quote_register_bls_multi("anvil".into(), d.clone(), payer.clone())
        .await
        .unwrap();
    let tx = op
        .register_bls_multi("anvil".into(), d.clone(), pops, q)
        .await
        .unwrap();
    let ua_hex = format!("0x{}", alloy::hex::encode(ua));
    let mut registered = String::new();
    for _ in 0..60 {
        registered = cast(&[
            "call",
            &registry,
            "isRegistered(bytes32)(bool)",
            &ua_hex,
            "--rpc-url",
            &rpc,
        ]);
        if registered == "true" {
            break;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    assert_eq!(registered, "true", "registerBlsMulti {tx}");
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let envelope = || Envelope {
        valid_until: now + 600,
        mode: 0,
        relayer: None,
        fee: "0".into(),
        fee_recipient: None,
    };
    // the holder pays the group's UA
    let p = sdk
        .wallet()
        .prepare_pay(Pay {
            signer: payer.clone(),
            chain: "anvil".into(),
            token: token.clone(),
            to: ua_hex.clone(),
            value: "1000".into(),
            meta: PayMeta {
                salt: None,
                pay_no: None,
                save: false,
                body: PayBody::None,
            },
            envelope: envelope(),
        })
        .await
        .unwrap();
    let q = op
        .quote(
            p.clone(),
            SubmitPath::SelfRelay {
                payer: payer.clone(),
            },
        )
        .await
        .unwrap();
    let paid = op.submit(p, q).await.unwrap();
    landed(&sdk, &paid).await;
    // the group spends: members 0 and 2 sign, member 0 coordinates
    let p = sdk
        .wallet()
        .prepare_transfer(Transfer {
            signer: member(0),
            chain: "anvil".into(),
            token: token.clone(),
            to: format!("0x{}{}", "00".repeat(12), "beef".repeat(10)),
            value: "7".into(),
            batch: "3".into(),
            envelope: envelope(),
        })
        .await
        .unwrap();
    let parts = vec![
        op.bls_multi_part(p.clone(), member(0)).await.unwrap(),
        op.bls_multi_part(p.clone(), member(2)).await.unwrap(),
    ];
    assert!(parts.iter().all(|x| op.bls_multi_part_ok(&p, x)));
    let q = op
        .quote(p.clone(), SubmitPath::SelfRelay { payer })
        .await
        .unwrap();
    let spent = op.submit_bls_multi(p, q, parts, false).await.unwrap();
    landed(&sdk, &spent).await;
}

/// The largest `bls12381-multi` group (unweighted, threshold `n / 2 + 1`) whose registration fitted one transaction in every
/// run on the local Nethermind copy, a chain capping the regular gas at 2^24 (`SCAAS_M20_BLS_FIND=1` measures it again):
/// `register_bls_multi` counts the whole raise above the table's quote as regular gas (owner 2026-11-22, kept as it
/// is; decisions CLI-SDK-0032's Change), so a larger group is refused `GasAboveTxCap` and must be split. 46 sits on the
/// edge (refused in one run, sent in another: the node's estimate moves with the chain's state); 47 and 48 were refused.
const BLS_MULTI_MAX_FIT: u32 = 45;
/// The smallest group refused in every run (the twin above the edge).
const BLS_MULTI_REFUSED: u32 = 48;

/// One `registerBlsMulti` of the group of members `first..first + n` (seed accounts, index 0) by self-relay: the quote, then
/// the registration (`Ok(tx)` sent, or the SDK's refusal before anything is signed). Each probe takes members no earlier
/// registration named: a member key the registry already holds makes the next group's estimate smaller (measured: 46
/// members refused on fresh keys, sent after a 45-member group of the same keys had landed).
async fn register_group(
    sdk: &Arc<Sdk>,
    seed: &str,
    payer: &KeyRef,
    first: u32,
    n: u32,
) -> Result<(String, [u8; 32]), scaas_sdk::SdkError> {
    let w = Wallet::from_mnemonic(REPO, "").unwrap();
    let keys: Vec<[u8; 256]> = (first..first + n)
        .map(|a| {
            w.ua_key(0x0121, a, 0)
                .unwrap()
                .key_data()
                .try_into()
                .unwrap()
        })
        .collect();
    let (d, _) = scaas_ua::bls_multi::build_key_data_unweighted(&keys, n as u16 / 2 + 1).unwrap();
    let ua = scaas_ua::bls_multi::ua_of(&d);
    let d = format!("0x{}", alloy::hex::encode(&d));
    let member = |account: u32| KeyRef::BlsMulti {
        seed: seed.into(),
        account,
        index: 0,
        key_data: d.clone(),
    };
    let op = sdk.op();
    let pops: Vec<BlsMultiPart> = (first..first + n)
        .map(|a| op.bls_multi_pop_part(member(a)).unwrap())
        .collect();
    let q = op
        .quote_register_bls_multi("copy".into(), d.clone(), payer.clone())
        .await?;
    println!(
        "M20 bls n {n} quote gas_limit {} regular_gas {}",
        q.gas_limit, q.regular_gas
    );
    let tx = op.register_bls_multi("copy".into(), d, pops, q).await;
    println!(
        "M20 bls n {n} register {}",
        tx.as_ref().map_or_else(|e| e.code(), |_| "sent")
    );
    Ok((tx?, ua))
}

/// Merged-tree review M20 (owner 2026-11-20) and the owner's ruling of 2026-11-22 on the raise: `register_bls_multi` against a
/// node that enforces EIP-7825 under EIP-8037 (a local Nethermind copy, never the live stack). A 64-member group is refused
/// `GasAboveTxCap` before anything is sent (the payer's pending nonce unchanged); [`BLS_MULTI_REFUSED`] members are refused the
/// same way, and the largest group that fitted in every run, [`BLS_MULTI_MAX_FIT`], lands. Env: `SCAAS_M20_RPC` (the copy's URL), `SCAAS_M20_BOOK` (the
/// deploy book), `SCAAS_M20_CHAIN_ID`; the seed's EVM key 0 funded; `SCAAS_M20_BLS_FIND=1` searches the largest count first
/// (each fitting probe lands). Prints `M20` lines; the run script records them.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs a local Nethermind copy with Amsterdam rules (clients/scaas-sdk/runs/2026-11-20-m20-nethermind.sh)"]
async fn e2e_bls_multi_group_limit_on_a_node() {
    let rpc = std::env::var("SCAAS_M20_RPC").expect("SCAAS_M20_RPC");
    let dep: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(std::env::var("SCAAS_M20_BOOK").unwrap()).unwrap(),
    )
    .unwrap();
    let chain_id: u64 = std::env::var("SCAAS_M20_CHAIN_ID")
        .unwrap()
        .parse()
        .unwrap();
    let registry = dep["ua_registry"].as_str().unwrap().to_ascii_lowercase();
    let uid = chain_uid_at(&rpc);
    let chain_profile = ChainProfile {
        key: "copy".into(),
        family: Family::Evm,
        chain_id: Some(chain_id),
        chain_uid: uid,
        rpc: vec![endpoint(&rpc)],
        rpc_policy: scaas_rpc::Policy::Failover,
        gateways: vec![],
        registry: Some(registry.clone()),
        factory: None,
        router: None,
        finality: Finality::Depth(1),
        tx_gas_cap: Some(1 << 24),
        tokens: vec![],
        gas: with_tx(GasRows {
            base: vec![],
            verify: vec![],
        }),
        max_valid_secs: None,
        gas_opt_in: vec!["reference".into()],
        verifiers: vec![],
        verifier_policy: scaas_rpc::Policy::Failover,
        #[cfg(feature = "pqz")]
        pqz_signers: vec![],
        dexes: vec![],
        wrappers: vec![],
        l1_fee: None,
        pinned_reads: true,
        #[cfg(feature = "zether-anon")]
        zether_pool: None,
        disabled_kinds: vec![],
        family_params: None,
    };
    // the app's total cap for this run (ARCH-POS-0033: the default is the block gas limit)
    let sdk = Sdk::open(SdkConfig {
        chain_profiles: vec![chain_profile],
        store: MemoryStore::new(),
        authenticator: None,
        rp_id: None,
        runtime: RuntimeChoice::Adopt(tokio::runtime::Handle::current()),
        limits: Limits {
            max_gas: Some(1 << 27),
            ..Limits::default()
        },
        clock: None,
        gas_tables: vec![],
    })
    .await
    .unwrap();
    let seed = sdk
        .vault()
        .import_words(ImportWords {
            label: "main".into(),
            words: sec(REPO),
            vault_passphrase: sec(PASS),
        })
        .await
        .unwrap()
        .id;
    let payer = KeyRef::Native {
        seed: seed.clone(),
        network: "evm".into(),
        index: 0,
    };
    let holder = cast(&["wallet", "address", "--mnemonic", REPO]);
    // the pending nonce: a refusal sends nothing, while an earlier probe's transaction may still be mining
    let nonce = || cast(&["nonce", &holder, "--block", "pending", "--rpc-url", &rpc]);
    let refused = |r: Result<(String, [u8; 32]), scaas_sdk::SdkError>| match r {
        Err(e) => e.code(),
        Ok((tx, _)) => panic!("sent {tx}"),
    };
    // the ruling: 64 members refused before anything is signed or sent
    let before = nonce();
    assert_eq!(
        refused(register_group(&sdk, &seed, &payer, 0, 64).await),
        "GasAboveTxCap"
    );
    assert_eq!(nonce(), before, "nothing sent for 64 members");
    // the largest count that fits: measured (each fitting probe lands), else the pinned figure
    if std::env::var("SCAAS_M20_BLS_FIND").is_ok() {
        let (mut lo, mut hi) = (2u32, 64u32); // a group has at least 2 members; lo fits (landed below), hi refused
        let mut first = 100;
        while hi - lo > 1 {
            let mid = (lo + hi) / 2;
            first += 64; // fresh members for every probe
            match register_group(&sdk, &seed, &payer, first, mid).await {
                Ok(_) => lo = mid,
                Err(e) => {
                    assert_eq!(e.code(), "GasAboveTxCap", "{mid} members");
                    hi = mid
                }
            }
        }
        println!("M20 bls largest fitting group {lo}");
    }
    // the twin above the edge is refused, nothing sent; the pinned largest group lands
    let max = BLS_MULTI_MAX_FIT;
    let before = nonce();
    assert_eq!(
        refused(register_group(&sdk, &seed, &payer, 1000, BLS_MULTI_REFUSED).await),
        "GasAboveTxCap"
    );
    assert_eq!(
        nonce(),
        before,
        "nothing sent for {BLS_MULTI_REFUSED} members"
    );
    let ua_hex = |ua: [u8; 32]| format!("0x{}", alloy::hex::encode(ua));
    let is_registered = |ua: &str| {
        cast(&[
            "call",
            &registry,
            "isRegistered(bytes32)(bool)",
            ua,
            "--rpc-url",
            &rpc,
        ])
    };
    let (tx, ua) = match register_group(&sdk, &seed, &payer, 2000, max).await {
        Ok(x) => x,
        Err(e) => panic!("{max} members: {}", e.code()),
    };
    println!("M20 tx {tx}");
    let mut registered = String::new();
    for _ in 0..120 {
        registered = is_registered(&ua_hex(ua));
        if registered == "true" {
            break;
        }
        tokio::time::sleep(Duration::from_millis(1000)).await;
    }
    let receipt = cast(&["receipt", &tx, "--json", "--rpc-url", &rpc]);
    let r: serde_json::Value = serde_json::from_str(&receipt).unwrap();
    println!(
        "M20 receipt status {} gasUsed {} block {}",
        r["status"], r["gasUsed"], r["blockNumber"]
    );
    assert_eq!(
        registered, "true",
        "registerBlsMulti of {max} included {tx}"
    );
}

/// Merged-tree review M20 (owner 2026-11-20), the PQZ part: one PQZ debit (`mtxConfidentialTransferSingle`) by SDK self-relay
/// on the copy (the `PQZ` precompile verifies the proof): two `mldsa65` UAs registered with their PQZ keys (split when the
/// cap requires it), the payer's public units shielded to the holder, both halves of its account prepared, then the single
/// transfer to the other UA. Env as `e2e_bls_multi_group_limit_on_a_node` plus `SCAAS_M20_TOKEN` (a `NORMAL_PQZ` token whose public
/// units the seed's EVM key 0 holds). Prints one `M20` line per figure.
#[cfg(feature = "pqz")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs a local Nethermind copy with the PQZ precompile (clients/scaas-sdk/runs/2026-11-20-m20-nethermind.sh)"]
async fn e2e_pqz_debit_on_a_node() {
    use scaas_sdk::account::{Register, RegisterAttrs};
    use scaas_sdk::confidential::{PqzAccountOp, PqzShield, PqzTransfer};
    let rpc = std::env::var("SCAAS_M20_RPC").expect("SCAAS_M20_RPC");
    // the payer: the seed's EVM key 0 (funded by the runner)
    let holder = Wallet::from_mnemonic(REPO, "")
        .unwrap()
        .native_key(Network::Evm, 0, None)
        .unwrap()
        .address()
        .unwrap();
    let dep: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(std::env::var("SCAAS_M20_BOOK").unwrap()).unwrap(),
    )
    .unwrap();
    let chain_id: u64 = std::env::var("SCAAS_M20_CHAIN_ID")
        .unwrap()
        .parse()
        .unwrap();
    let token = std::env::var("SCAAS_M20_TOKEN")
        .unwrap()
        .to_ascii_lowercase();
    let registry = dep["ua_registry"].as_str().unwrap().to_ascii_lowercase();
    let factory = dep["token_factory"].as_str().unwrap().to_ascii_lowercase();
    let profile_with = |cap: Option<u64>| {
        let mut chain_profile = registry_profile(&rpc, &registry, cap);
        (
            chain_profile.key,
            chain_profile.chain_id,
            chain_profile.finality,
        ) = ("copy".into(), Some(chain_id), Finality::Depth(1));
        chain_profile.factory = Some(factory.clone());
        chain_profile.gas_opt_in = vec!["reference".into()];
        chain_profile.tokens = vec![ListedToken {
            address: token.clone(),
            symbol: "m20PQ".into(),
            decimals: 6,
        }];
        chain_profile
    };
    let open = |cap: Option<u64>| {
        let chain_profile = profile_with(cap);
        async move {
            let sdk = Sdk::open(SdkConfig {
                chain_profiles: vec![chain_profile],
                store: MemoryStore::new(),
                authenticator: None,
                rp_id: None,
                runtime: RuntimeChoice::Adopt(tokio::runtime::Handle::current()),
                limits: Limits {
                    max_gas: Some(1 << 27),
                    ..Limits::default()
                },
                clock: None,
                gas_tables: vec![],
            })
            .await
            .unwrap();
            let seed = sdk
                .vault()
                .import_words(ImportWords {
                    label: "main".into(),
                    words: sec(REPO),
                    vault_passphrase: sec(PASS),
                })
                .await
                .unwrap()
                .id;
            (sdk, seed)
        }
    };
    // the registrations on the capped chain profile (owner ruling 2026-11-20): quoted from the gas table's rows, one transaction
    // when it fits (whole <= 66 % of the block gas limit, regular <= the cap), else `register` then `storePqzPop`
    let (sdk, seed) = open(Some(1 << 24)).await;
    let payer = KeyRef::Native {
        seed: seed.clone(),
        network: "evm".into(),
        index: 0,
    };
    let ua_key = |account: u32| KeyRef::Ua {
        seed: seed.clone(),
        kind: 0x0131,
        account,
        index: 0,
    };
    let acc = sdk.account();
    let mut uas = vec![];
    for a in [1u32, 2] {
        let writes = reviewed_and_signed(
            &acc,
            Register {
                key: ua_key(a),
                chain: "copy".into(),
                attrs: RegisterAttrs {
                    pqz_key: true,
                    kem: false,
                    payment_kem: scaas_sdk::account::PaymentKemAttrs::NONE,
                },
                payer: payer.clone(),
            },
        )
        .await
        .unwrap();
        uas.push(writes[0].ua());
        println!(
            "M20 register {a} form: {} transaction(s) {:?}",
            writes.len(),
            writes.iter().map(|w| w.entry()).collect::<Vec<_>>()
        );
        for w in writes {
            let q = acc
                .quote_registry_write(w.clone())
                .await
                .unwrap()
                .expect("not stored yet");
            println!(
                "M20 register {a} {} quote gas_limit {} regular_gas {}",
                w.entry(),
                q.gas_limit,
                q.regular_gas
            );
            let limit = q.gas_limit;
            let op = acc.submit_registry_write(w.clone(), q).await.unwrap();
            let s = follow(&sdk, op).await;
            let (line, used) = receipt_line(&rpc, &holder, &s);
            println!("M20 register {a} {} {line}", w.entry());
            assert!(matches!(s, OpState::Landed { .. }), "{}: {s:?}", w.entry());
            // owner 2026-11-20 (the registry-write margin lowered): the quote never below the gas the node used
            assert!(
                used.is_some_and(|u| u <= limit),
                "{}: gasUsed {used:?} above the quote {limit}",
                w.entry()
            );
        }
        let r = acc
            .registration_of("copy".into(), uas.last().unwrap().clone())
            .await
            .unwrap();
        println!("M20 registered {a} proven {}", r.pqz_proven);
    }
    let envelope = || Envelope {
        valid_until: now() + 600,
        mode: 0,
        relayer: None,
        fee: "0".into(),
        fee_recipient: None,
    };
    let op = sdk.op();
    let run = |p: std::sync::Arc<scaas_sdk::op::Prepared>, label: &'static str| {
        let (op, sdk, payer, rpc, holder) = (
            op.clone(),
            sdk.clone(),
            payer.clone(),
            rpc.clone(),
            holder.clone(),
        );
        async move {
            let q = op
                .quote(p.clone(), SubmitPath::SelfRelay { payer })
                .await
                .unwrap();
            println!(
                "M20 {label} quote gas_limit {} regular_gas {}",
                q.gas_limit, q.regular_gas
            );
            let limit = q.gas_limit;
            let id = op.submit(p, q).await.unwrap();
            let s = follow(&sdk, id).await;
            let (line, used) = receipt_line(&rpc, &holder, &s);
            println!("M20 {label} {line}");
            assert!(matches!(s, OpState::Landed { .. }), "{label}: {s:?}");
            assert!(
                used.is_some_and(|u| u <= limit),
                "{label}: gasUsed {used:?} above the quote {limit}"
            );
        }
    };
    let conf = sdk.confidential();
    let shield = conf
        .prepare_pqz_shield(PqzShield {
            signer: payer.clone(),
            chain: "copy".into(),
            token: token.clone(),
            batch: "0".into(),
            to_ua: uas[0].clone(),
            amount: "1000000".into(),
            envelope: envelope(),
        })
        .await
        .unwrap();
    run(shield, "shield").await;
    for half in ["0", "1"] {
        let p = conf
            .prepare_pqz_prepare_acc(PqzAccountOp {
                signer: ua_key(1),
                chain: "copy".into(),
                token: token.clone(),
                batch: "0".into(),
                ua: uas[0].clone(),
                key_version: 0,
                value: half.into(),
                envelope: envelope(),
            })
            .await
            .unwrap();
        run(p, "prepare_acc").await;
    }
    let block: u64 = cast(&["block-number", "--rpc-url", &rpc]).parse().unwrap();
    let debit = conf
        .prepare_pqz_transfer(PqzTransfer {
            accept_token_key_exposure: None,
            signer: ua_key(1),
            chain: "copy".into(),
            token: token.clone(),
            batch: "1".into(),
            key_version: 0,
            to_ua: uas[1].clone(),
            amount: "30".into(),
            valid_until_block: block + 200,
            envelope: envelope(),
            rebuilds: None,
        })
        .await
        .unwrap();
    run(debit, "transfer_single").await;
    // OPL-0005 (6): a first use and a shield to the account's own UA run beside a debit, in both orders. The credit just landed
    // is the second account's first
    let send = |p: std::sync::Arc<scaas_sdk::op::Prepared>| {
        let (op, payer) = (op.clone(), payer.clone());
        async move {
            let q = op.quote(p.clone(), SubmitPath::SelfRelay { payer }).await;
            op.submit(p, q.unwrap()).await.unwrap()
        }
    };
    for debit_first in [true, false] {
        let block: u64 = cast(&["block-number", "--rpc-url", &rpc]).parse().unwrap();
        let debit = || {
            conf.prepare_pqz_transfer(PqzTransfer {
                accept_token_key_exposure: None,
                signer: ua_key(2),
                chain: "copy".into(),
                token: token.clone(),
                batch: "1".into(),
                key_version: 0,
                to_ua: uas[0].clone(),
                amount: "10".into(),
                valid_until_block: block + 200,
                rebuilds: None,
                envelope: envelope(),
            })
        };
        let first = || {
            conf.prepare_pqz_prepare_acc(PqzAccountOp {
                signer: payer.clone(),
                chain: "copy".into(),
                token: token.clone(),
                batch: "2".into(),
                ua: uas[1].clone(),
                key_version: 0,
                value: if debit_first { "0" } else { "1" }.into(),
                envelope: envelope(),
            })
        };
        let shield = || {
            conf.prepare_pqz_shield(PqzShield {
                signer: payer.clone(),
                chain: "copy".into(),
                token: token.clone(),
                batch: "3".into(),
                to_ua: uas[1].clone(),
                amount: "5".into(),
                envelope: envelope(),
            })
        };
        let mut ids = vec![];
        if debit_first {
            ids.push(send(debit().await.unwrap()).await);
        }
        ids.push(send(first().await.unwrap()).await);
        ids.push(send(shield().await.unwrap()).await);
        if !debit_first {
            ids.push(send(debit().await.unwrap()).await);
        }
        for id in ids {
            let s = follow(&sdk, id).await;
            assert!(matches!(s, OpState::Landed { .. }), "{debit_first}: {s:?}");
        }
    }
}

/// An operation's end with its transaction's receipt (status, `gasUsed`) when it landed (the M20 record), and that
/// `gasUsed`: a `Landed` names the block of the operation's fact (its hash), so the payer's transaction is found in that block.
#[cfg(feature = "pqz")]
fn receipt_line(rpc: &str, payer: &str, s: &OpState) -> (String, Option<u64>) {
    match s {
        OpState::Landed { block, .. } => {
            // the block by number through the raw RPC (its `transactions`: the hashes)
            let b: serde_json::Value = serde_json::from_str(&cast(&[
                "rpc",
                "eth_getBlockByNumber",
                &format!("{block:#x}"),
                "false",
                "--rpc-url",
                rpc,
            ]))
            .unwrap();
            let (mut out, mut gas) = (format!("landed block {block}"), None);
            for tx in b["transactions"]
                .as_array()
                .unwrap_or_else(|| panic!("no transactions in {b}"))
            {
                let tx = tx
                    .as_str()
                    .map_or_else(|| tx["hash"].as_str().unwrap().to_string(), String::from);
                let r: serde_json::Value = serde_json::from_str(&cast(&[
                    "receipt",
                    &tx,
                    "--json",
                    "--async",
                    "--rpc-url",
                    rpc,
                ]))
                .unwrap();
                if r["from"]
                    .as_str()
                    .is_some_and(|f| f.eq_ignore_ascii_case(payer))
                {
                    let used = u64::from_str_radix(
                        r["gasUsed"].as_str().unwrap().trim_start_matches("0x"),
                        16,
                    )
                    .unwrap();
                    out += &format!(" tx {tx} status {} gasUsed {used}", r["status"]);
                    gas = Some(used);
                }
            }
            (out, gas)
        }
        other => (format!("state {other:?}"), None),
    }
}

/// Plan T21's two path controls (spec §12.2, §18 "App cores"): an app record signed through the SDK is accepted by the deployed
/// registry itself, path A by `requirePortableApp` (a registered `secp256k1` UA), path B by `requireAuthorized` (the same UA,
/// and the seed's native EVM key over `UAAuth`), and `verify_app_record` agrees; the control's twin (one signature byte
/// changed) is refused by the registry.
#[cfg(feature = "app-core")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs anvil, forge, cast and smartcontracts/evm/lib (gate sdk-e2e)"]
async fn e2e_app_records_on_anvil() {
    use scaas_sdk::app_core::{AppCore, AppDesc, AppPath, AppUaSig};
    const SECP: u16 = 0x0108;
    const APP_ID: &str = "0x5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a";
    let (_anvil, rpc) = anvil().await;
    let rpc = rpc.as_str();
    let port = rpc.rsplit(':').next().unwrap();
    funded_holder(rpc);
    let dep = deploy(rpc, &format!("local-31337-{port}-testnet"), &[]);
    let registry = dep["ua_registry"].as_str().unwrap().to_ascii_lowercase();
    let (sdk, seed) = sdk_on(registry_profile(rpc, &registry, Some(1 << 24))).await;
    let ua = register_with_sdk(&sdk, &seed, SECP, 0, false).await;
    let core = AppCore::new(
        sdk.clone(),
        AppDesc {
            app_id: Some(APP_ID.into()),
            name: "E2E App".into(),
            class: None,
            labels: vec!["scaas/e2e-app/v1/".into()],
        },
    )
    .unwrap();
    let record = |domain: serde_json::Value| {
        let mut fields = vec![
            serde_json::json!({"name": "name", "type": "string"}),
            serde_json::json!({"name": "version", "type": "string"}),
        ];
        for (k, t) in [
            ("chainId", "uint256"),
            ("verifyingContract", "address"),
            ("salt", "bytes32"),
        ] {
            if domain.get(k).is_some() {
                fields.push(serde_json::json!({"name": k, "type": t}));
            }
        }
        serde_json::json!({
            "types": {"EIP712Domain": fields, "Note": [{"name": "id", "type": "bytes32"}, {"name": "body", "type": "string"}]},
            "primaryType": "Note",
            "domain": domain,
            "message": {"id": format!("0x{}", "11".repeat(32)), "body": "hello"},
        })
        .to_string()
    };
    let hx = |b: &[u8]| {
        format!(
            "0x{}",
            b.iter().map(|x| format!("{x:02x}")).collect::<String>()
        )
    };
    let ok = |args: &[&str]| {
        let out = Command::new("cast")
            .args(["call", "--rpc-url", rpc, &registry])
            .args(args)
            .output()
            .expect("cast in PATH");
        out.status.success()
    };
    let flipped = |s: &[u8]| {
        let mut s = s.to_vec();
        s[7] ^= 1;
        s
    };
    let key = KeyRef::Ua {
        seed: seed.clone(),
        kind: SECP,
        account: 0,
        index: 0,
    };
    let uasig = "(bytes,bytes,(uint16,(uint16,bytes)[],bytes)[])";

    // path A: requirePortableApp(ua, appId, typedDigest, UASig{"", sig, []})
    let pa = record(serde_json::json!({"name": "E2E App", "version": "1", "salt": APP_ID}));
    let sa = core
        .sign_app_record(key.clone(), AppPath::Portable, pa.clone())
        .await
        .unwrap();
    let call_a = |sig: &[u8]| {
        ok(&[
            &format!("requirePortableApp(bytes32,bytes32,bytes32,{uasig})"),
            &ua,
            APP_ID,
            &sa.digest,
            &format!("({},{},[])", hx(&sa.key_data), hx(sig)),
        ])
    };
    assert!(
        call_a(&sa.signature),
        "requirePortableApp accepts the SDK's record"
    );
    assert!(
        !call_a(&flipped(&sa.signature)),
        "the twin: one byte changed"
    );
    let v = |p: AppPath, t: String, u: String, key_data: Vec<u8>, signature: Vec<u8>| {
        let core = core.clone();
        async move {
            core.verify_app_record(
                "anvil".into(),
                u,
                p,
                t,
                AppUaSig {
                    key_data,
                    signature,
                    members: vec![],
                },
            )
            .await
            .unwrap()
        }
    };
    assert!(
        v(
            AppPath::Portable,
            pa.clone(),
            ua.clone(),
            vec![],
            sa.signature.clone()
        )
        .await
    );

    // path B: requireAuthorized(ua, appPurpose(appId), typedDigest, UASig{keyData, sig, []}), by the UA and by the native key
    let cb = record(
        serde_json::json!({"name": "E2E App", "version": "1", "chainId": "31337",
        "verifyingContract": "0x00000000000000000000000000000000000000aa"}),
    );
    let b = || AppPath::ChainBound {
        chain: "anvil".into(),
        purpose: None,
    };
    let app_id: [u8; 32] = alloy::hex::decode(&APP_ID[2..])
        .unwrap()
        .try_into()
        .unwrap();
    let purpose = hx(&scaas_ua::ua_portable::app_purpose(&app_id).unwrap());
    let sb = core.sign_app_record(key, b(), cb.clone()).await.unwrap();
    let call_b = |who: &str, key_data: &[u8], sig: &[u8], digest: &str| {
        ok(&[
            &format!("requireAuthorized(bytes32,bytes32,bytes32,{uasig})"),
            who,
            &purpose,
            digest,
            &format!("({},{},[])", hx(key_data), hx(sig)),
        ])
    };
    assert!(
        call_b(&ua, &sb.key_data, &sb.signature, &sb.digest),
        "requireAuthorized accepts the UA's record"
    );
    assert!(
        !call_b(&ua, &sb.key_data, &flipped(&sb.signature), &sb.digest),
        "the twin"
    );
    assert!(
        v(
            b(),
            cb.clone(),
            ua.clone(),
            sb.key_data.clone(),
            sb.signature.clone()
        )
        .await
    );
    let native = KeyRef::Native {
        seed: seed.clone(),
        network: "evm".into(),
        index: 0,
    };
    let sn = core.sign_app_record(native, b(), cb.clone()).await.unwrap();
    let holder = Wallet::from_mnemonic(REPO, "")
        .unwrap()
        .native_key(Network::Evm, 0, None)
        .unwrap()
        .address()
        .unwrap()
        .to_ascii_lowercase();
    let nid = format!("0x{:0>64}", holder.trim_start_matches("0x"));
    assert!(
        call_b(&nid, &[], &sn.signature, &sn.digest),
        "requireAuthorized accepts the native key's record"
    );
    assert!(
        !call_b(&nid, &[], &flipped(&sn.signature), &sn.digest),
        "the twin"
    );
    assert!(v(b(), cb, nid, vec![], sn.signature.clone()).await);
}

/// Plan T41.evm (spec §27.5 (c)) on `anvil`: A (the seed's EVM key 0, the token holder) signs a pay to B (key 1, holding only
/// ether) and hands it off; B imports it, quotes a self-relay by its own key, submits it and sees `Landed`, and A's handed-off
/// row ends `Landed` by the same fact; the same blob again is `ImportConsumed`; a blob bound to C (key 2) is
/// `ImportRelayerBound` for B; A's own self-relay of its own pay lands.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs anvil, forge, cast and smartcontracts/evm/lib (gate sdk-e2e)"]
async fn e2e_hand_off_on_anvil() {
    use scaas_sdk::op::ImportExpect;
    let (_anvil, rpc) = anvil().await;
    let rpc = rpc.as_str();
    let port = rpc.rsplit(':').next().unwrap();
    let holder = funded_holder(rpc);
    let w = Wallet::from_mnemonic(REPO, "").unwrap();
    let addr = |i| {
        w.native_key(Network::Evm, i, None)
            .unwrap()
            .address()
            .unwrap()
            .to_ascii_lowercase()
    };
    let (b, c) = (addr(1), addr(2));
    cast(&[
        "rpc",
        "--rpc-url",
        rpc,
        "anvil_setBalance",
        &b,
        "0x8ac7230489e80000",
    ]);
    let name = format!("local-31337-{port}-testnet");
    let dep = deploy(
        rpc,
        &name,
        &[("DEMO_SUPPLY", "1000000000000"), ("DEMO_HOLDER", &holder)],
    );
    let token = dep["demo_token"].as_str().unwrap().to_ascii_lowercase();
    let uid = chain_uid_at(rpc);
    let row = |fresh| GasBase {
        variant: None,
        per_item_also: None,
        entry: "mtxPay".into(),
        kind: "token".into(),
        fresh,
        gas: 400_000,
        per_byte: None,
        save: None,
        fee_extra: None,
        ua_extra: None,
        per_item: None,
        regular: None,
    };
    let chain_profile = ChainProfile {
        key: "anvil".into(),
        family: Family::Evm,
        chain_id: Some(31337),
        chain_uid: uid,
        rpc: vec![endpoint(rpc)],
        rpc_policy: scaas_rpc::Policy::Failover,
        gateways: vec![],
        registry: None,
        factory: None,
        router: None,
        finality: Finality::Depth(0),
        tx_gas_cap: Some(1 << 24),
        tokens: vec![ListedToken {
            address: token.clone(),
            symbol: "DEMO".into(),
            decimals: 0,
        }],
        gas: with_tx(GasRows {
            base: vec![row(true), row(false)],
            verify: vec![GasVerify {
                line: Default::default(),
                signer: 0,
                gas: 0,
                sig_bytes: 0,
                margin: 0,
                per_item: None,
            }],
        }),
        max_valid_secs: None,
        verifiers: vec![],
        verifier_policy: scaas_rpc::Policy::Failover,
        #[cfg(feature = "pqz")]
        pqz_signers: vec![],
        gas_opt_in: vec!["reference".into()],
        dexes: vec![],
        wrappers: vec![],
        l1_fee: None,
        pinned_reads: true,
        #[cfg(feature = "zether-anon")]
        zether_pool: None,
        disabled_kinds: vec![],
        family_params: None,
    };
    let (sa, seed_a) = sdk_on(chain_profile.clone()).await;
    let (sb, seed_b) = sdk_on(chain_profile).await;
    let key = |seed: &str, index| KeyRef::Native {
        seed: seed.into(),
        network: "evm".into(),
        index,
    };
    let to_b = format!("0x{}{}", "00".repeat(12), &b[2..]);
    let pay = |no: &str, mode: u32, relayer: Option<String>| Pay {
        signer: key(&seed_a, 0),
        chain: "anvil".into(),
        token: token.clone(),
        to: to_b.clone(),
        value: "1000".into(),
        meta: PayMeta {
            salt: None,
            pay_no: Some(format!("0x{no:0>64}")),
            save: false,
            body: PayBody::Note {
                note: "hand-off".into(),
            },
        },
        envelope: Envelope {
            valid_until: now() + 600,
            mode,
            relayer,
            fee: "0".into(),
            fee_recipient: None,
        },
    };
    let expect = ImportExpect {
        chain: "anvil".into(),
        payee: vec![to_b.clone()],
        payer: key(&seed_b, 1),
    };
    // A hands off; B imports, quotes, submits: Landed, and A's row with it
    let p = sa.wallet().prepare_pay(pay("1", 0, None)).await.unwrap();
    let blob = sa.op().hand_off(p.clone()).await.unwrap();
    let imported = sb
        .op()
        .import_signed(blob.clone(), expect.clone())
        .await
        .unwrap();
    let q = sb
        .op()
        .quote(
            imported.clone(),
            SubmitPath::SelfRelay {
                payer: key(&seed_b, 1),
            },
        )
        .await
        .unwrap();
    let op = sb.op().submit(imported, q).await.unwrap();
    let last = follow(&sb, op).await;
    assert!(
        matches!(last, OpState::Landed { .. }),
        "B's import: {last:?}"
    );
    assert!(
        matches!(follow(&sa, p.id()).await, OpState::Landed { .. }),
        "A's handed-off row"
    );
    // the same blob again
    let again = sb.op().import_signed(blob, expect.clone()).await;
    assert_eq!(again.err().map(|e| e.code()), Some("ImportConsumed"));
    // a blob bound to C
    let p = sa.wallet().prepare_pay(pay("2", 1, Some(c))).await.unwrap();
    let bound = sa.op().hand_off(p).await.unwrap();
    let r = sb.op().import_signed(bound, expect).await;
    assert_eq!(r.err().map(|e| e.code()), Some("ImportRelayerBound"));
    // A's own self-relay of its own pay
    let p = sa.wallet().prepare_pay(pay("3", 0, None)).await.unwrap();
    let q = sa
        .op()
        .quote(
            p.clone(),
            SubmitPath::SelfRelay {
                payer: key(&seed_a, 0),
            },
        )
        .await
        .unwrap();
    let op = sa.op().submit(p, q).await.unwrap();
    assert!(
        matches!(follow(&sa, op).await, OpState::Landed { .. }),
        "A's own self-relay"
    );
}

/// `rows` with the transaction row at Ethereum's figures (T26 B2-1: the SDK carries no gas figure; a test's table does).
fn with_tx(mut rows: scaas_sdk::GasRows) -> scaas_sdk::GasRows {
    rows.base.push(scaas_sdk::GasBase {
        variant: None,
        per_item_also: None,
        entry: "transaction".into(),
        kind: "evm".into(),
        fresh: false,
        gas: 21_000,
        per_byte: Some(scaas_sdk::GasPerByte {
            input: "calldata".into(),
            gas: 64,
            regular: None,
            measured_max: None,
        }),
        save: None,
        fee_extra: None,
        ua_extra: None,
        per_item: None,
        regular: None,
    });
    rows
}

/// `x` as a native id: `0x` + 24 zeros + the address.
#[cfg(any(
    feature = "zether-anon",
    all(feature = "account", any(feature = "zether", feature = "dex"))
))]
fn padded(x: &str) -> String {
    format!("0x{}{}", "00".repeat(12), x[2..].to_ascii_lowercase())
}

/// A local gateway fixture (L4 Task 34): it lists `token` with either withdraw at fee [`PoolGate::FEE`], the hidden deposit
/// at 0 (it pays the token's `confidentialFee`, 0 here, and no other fee: CTR-ZTH-0005) and the fee-0 entries, serves the
/// vectors' transcript, builds each posted entry's calldata from its named fields and sends it on anvil by the deployer,
/// whom it names as its relayer. No node: the real node's run is another.
#[cfg(feature = "zether-anon")]
struct PoolGate {
    url: String,
    token: Arc<std::sync::Mutex<String>>,
    /// `(entry, intent id)` of each post, as sent
    posts: Arc<std::sync::Mutex<Vec<(String, String)>>>,
}

#[cfg(feature = "zether-anon")]
impl PoolGate {
    const FEE: &'static str = "2";

    async fn new(rpc: &str, uid: &str) -> PoolGate {
        use serde_json::{json, Value};
        let token: Arc<std::sync::Mutex<String>> = Arc::default();
        let posts: Arc<std::sync::Mutex<Vec<(String, String)>>> = Arc::default();
        let (t, sent, rpc, uid) = (token.clone(), posts.clone(), rpc.to_owned(), uid.to_owned());
        let answer = move |_: &str, path: &str, body: &[u8]| -> (u16, Vec<u8>) {
            let t = t.lock().unwrap().clone();
            let out = |s: u16, v: Value| (s, serde_json::to_vec(&v).unwrap());
            if path == "/transcript" {
                return (200, transcript());
            }
            if path == "/v1/gateway" {
                let fee = PoolGate::FEE;
                let pool = json!({"token": t, "design": "zether", "relayer": padded(DEPLOYER_ADDRESS),
                    "fee_min": {"withdraw": fee, "withdraw_hidden": fee, "deposit_hidden": "0"},
                    "fee0_entries": ["mtxPoolDepositPublic", "mtxPoolRagequit"]});
                return out(
                    200,
                    json!({"api": 1, "chains": [{"chain": 31337, "chain_key": "evm:31337", "chain_uid": uid,
                        "family": "evm", "routes": ["ops"], "pool_tokens": [pool]}]}),
                );
            }
            if let Some(id) = path.strip_prefix("/v1/intents/") {
                return match sent.lock().unwrap().iter().any(|(_, i)| i == id) {
                    true => out(200, json!({"intent_id": id, "state": "sent"})),
                    false => out(404, json!({"code": "NOT_FOUND"})),
                };
            }
            assert_eq!(path, "/v1/op");
            let body: Value = serde_json::from_slice(body).unwrap();
            let (op, id) = (&body["op"], body["intent_id"].as_str().unwrap());
            assert_eq!(body["chain"], 31337);
            assert_eq!(op["token"], json!(t));
            // counted as it arrives: the count is of what the SDK sent, and the SDK may read a landing before `cast` has
            // its receipt
            let entry = op["entry"].as_str().unwrap().to_owned();
            sent.lock().unwrap().push((entry, id.to_owned()));
            cast(&[
                "send",
                "--rpc-url",
                &rpc,
                "--private-key",
                DEPLOYER,
                &t,
                &pool_calldata(op, &t),
            ]);
            out(202, json!({"status": "queued", "intent_id": id}))
        };
        let (url, _) = fake_http::serve(Arc::new(answer)).await;
        PoolGate { url, token, posts }
    }

    /// The chain profile that names this gateway and its transcript.
    fn chain_profile(&self, rpc: &str, registry: &str, factory: &str) -> ChainProfile {
        let mut p = registry_profile(rpc, registry, Some(1 << 24));
        p.factory = Some(factory.to_owned());
        p.gateways = vec![endpoint(&self.url)];
        p.gas = with_tx(GasRows::default());
        p.zether_pool = Some(scaas_sdk::config::ZetherPoolRelease {
            transcript: vec![endpoint(&format!("{}/transcript", self.url))],
            transcript_sha256: hex32(&scaas_ua::sha256(&transcript())),
            valid_blocks: None,
        });
        p
    }

    /// `p` through this gateway to its landing: one more post, of `entry`; the operation.
    async fn lands(&self, sdk: &Arc<Sdk>, entry: &str, p: Arc<scaas_sdk::op::Prepared>) -> String {
        assert_eq!(p.entry(), entry);
        let before = self.posts.lock().unwrap().len();
        let q = sdk.op().quote(p.clone(), SubmitPath::Gateway).await;
        let op = sdk.op().submit(p, q.unwrap()).await.unwrap();
        landed(sdk, &op).await;
        let posts = self.posts.lock().unwrap();
        assert_eq!(posts.len(), before + 1, "{entry} is posted once");
        assert_eq!(posts[before].0, entry);
        op
    }
}

#[cfg(feature = "zether-anon")]
fn hex32(b: &[u8]) -> String {
    let h: String = b.iter().map(|x| format!("{x:02x}")).collect();
    format!("0x{h}")
}

#[cfg(feature = "zether-anon")]
fn transcript() -> Vec<u8> {
    let p = "/../../smartcontracts/vectors/zether-pool/srs/eip4844-2p15.json";
    std::fs::read(format!("{}{p}", env!("CARGO_MANIFEST_DIR"))).unwrap()
}

/// The calldata of the posted pool entry `op` on `token`, from its named fields alone.
#[cfg(feature = "zether-anon")]
fn pool_calldata(op: &serde_json::Value, token: &str) -> String {
    use scaas_ua::wallet::entries::{entry, entry_rows, unsigned_entry, unsigned_rows};
    let name = op["entry"].as_str().unwrap();
    let to: Vec<u8> = (0..20)
        .map(|i| u8::from_str_radix(&token[2 + 2 * i..4 + 2 * i], 16).unwrap())
        .collect();
    let to: [u8; 20] = to.try_into().unwrap();
    let args = op["args"].as_object().unwrap();
    if let Some(r) = unsigned_rows()
        .iter()
        .find(|r| (r.kind, r.entry) == ("zether", name))
    {
        return hex32(&unsigned_entry(r.name, &to, &op["args"]).unwrap().calldata);
    }
    let rows = entry_rows();
    let row = |r: &&_| -> bool {
        let r: &scaas_ua::wallet::entries::EntryRow = r;
        r.entry == name && r.kinds.contains(&"zether")
    };
    let r = rows.iter().find(row).unwrap();
    let signed = |k: &str| r.fields.split(',').any(|f| f.ends_with(&format!(" {k}")));
    let (m, x): (Vec<_>, Vec<_>) = args.clone().into_iter().partition(|(k, _)| signed(k));
    let of =
        |v: Vec<(String, serde_json::Value)>| serde_json::Value::Object(v.into_iter().collect());
    let b = entry(r.name, "zether", &to, &of(m), &of(x), &op["auth"]).unwrap();
    hex32(&b.calldata)
}

/// Zether anonymity L4 Task 34, over the gateway fixture [`PoolGate`]: public deposits for oneself and for a payee by its
/// published request, a hidden deposit, the payee's scan, a withdraw to a public balance and one to a Zether account, a
/// hidden-amount withdraw, a ragequit, and a wallet opened fresh from the same words that finds the same notes. UNAUDITED.
#[cfg(all(feature = "zether-anon", feature = "account"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs anvil, forge, cast and smartcontracts/evm/lib (gate sdk-e2e)"]
async fn zether_anon_deposits_withdraws_and_recovery_on_anvil() {
    use scaas_sdk::account::{PaymentKemAttrs, RegisterAttrs};
    use scaas_sdk::confidential::pool_deposit::{ZetherAnonDepositHidden, ZetherAnonDepositPublic};
    use scaas_sdk::confidential::pool_notes::ZetherAnonNoteRef;
    use scaas_sdk::confidential::pool_ragequit::ZetherAnonRagequit;
    use scaas_sdk::confidential::pool_withdraw::{
        ZetherAnonLeg, ZetherAnonWithdraw, ZetherAnonWithdrawHidden,
    };
    use scaas_sdk::confidential::receive::AnonReceiveRequest;
    use scaas_sdk::confidential::AnonPayee;
    use scaas_sdk::confidential::{
        ZetherAnonAmount, ZetherAnonNoteState, ZetherAnonScanRequest, ZetherBalanceRequest,
        ZetherRollOver, ZetherShield,
    };
    const ED25519: u16 = 0x0102;
    let (_anvil, rpc) = anvil().await;
    let rpc = rpc.as_str();
    let port = rpc.rsplit(':').next().unwrap();
    let holder = funded_holder(rpc);
    let name = format!("local-31337-{port}-testnet");
    let dep = deploy(rpc, &name, &[("DEPLOY_ZETHER", "true")]);
    let at = |k: &str| dep[k].as_str().unwrap().to_ascii_lowercase();
    let z = format!("0x{}", "00".repeat(32));
    let reg = format!("(0x{},0,0,{z},{z})", "00".repeat(20));
    let pool = format!("(1,[100],0,false,0,{z},0)");
    let of = ["2", "1", &z, &z, &pool, &reg];
    let token = zether_token_of(rpc, &at("token_factory"), &holder, of);
    let gate = PoolGate::new(rpc, &chain_uid_at(rpc)).await;
    token.clone_into(&mut gate.token.lock().unwrap());
    let chain_profile = gate.chain_profile(rpc, &at("zether_registry"), &at("token_factory"));
    let (sdk, seed) = sdk_on(chain_profile.clone()).await;
    let conf = sdk.confidential();
    conf.zether_anon_load_reference("anvil".into())
        .await
        .unwrap();

    // the two Zether accounts and the payee, which publishes the request it is paid by
    let ua0 = register_with_sdk(&sdk, &seed, 0x0141, 0, false).await;
    let ua1 = register_with_sdk(&sdk, &seed, 0x0141, 1, false).await;
    let kem = RegisterAttrs {
        pqz_key: false,
        kem: false,
        payment_kem: PaymentKemAttrs {
            zether_pool: true,
            pqz_pool: false,
        },
    };
    let payee = register_attrs(&sdk, &seed, ED25519, 20, kem).await;
    let receive = AnonReceiveRequest {
        seed: seed.clone(),
        key: KeyRef::Ua {
            seed: seed.clone(),
            kind: ED25519,
            account: 20,
            index: 0,
        },
        chain: "anvil".into(),
        token: token.clone(),
        version: 1,
        k: None,
        dedicate: None,
        unnamed_key: false,
        no_republication: false,
        hidden_payout: false,
        payer: Some(key0(&seed)),
    };
    // the registry lists the payee's version 1: its dedications, none, are confirmed once before a publication (ZAP-0078)
    let known = conf.zether_anon_dedications_confirm(receive.clone(), vec![]);
    known.await.unwrap();
    let plan = conf.zether_anon_publish_request(receive).await.unwrap();
    let q = conf.zether_anon_receive_quote(plan.clone()).await.unwrap();
    let terms = plan.terms();
    let r = conf.zether_anon_receive_submit(plan, q, terms).await;
    landed(&sdk, &r.unwrap().op.expect("the registry write")).await;

    let block = || -> u64 { cast(&["block-number", "--rpc-url", rpc]).parse().unwrap() };
    let me = padded(&holder);
    let scan_of = |ua: &str, account: Option<u32>| ZetherAnonScanRequest {
        seed: seed.clone(),
        ua: ua.to_owned(),
        chain: "anvil".into(),
        token: token.clone(),
        account,
        table_bits: Some(18),
        bound_bits: Some(20),
        asp: None,
    };
    let public = || ZetherAnonDepositPublic {
        seed: seed.clone(),
        key: key0(&seed),
        chain: "anvil".into(),
        token: token.clone(),
        denomination: "100".into(),
        payee: None,
        confirmed: None,
        valid_until_block: block() + 1000,
        dummy: false,
        group: None,
        attestation: None,
        second_auditor: None,
    };
    let value = |v: &str| ZetherAnonAmount::Value { amount: v.into() };

    // two public deposits for oneself, one for the payee
    for _ in 0..2 {
        let p = conf.zether_anon_deposit_public(public()).await.unwrap();
        gate.lands(&sdk, "mtxPoolDepositPublic", p).await;
    }
    let to = AnonPayee::Published { ua: payee.clone() };
    let shown = conf.zether_anon_payee_terms("anvil".into(), token.clone(), to.clone());
    let paid = ZetherAnonDepositPublic {
        confirmed: Some(shown.await.unwrap()),
        payee: Some(to),
        ..public()
    };
    let p = conf.zether_anon_deposit_public(paid).await.unwrap();
    gate.lands(&sdk, "mtxPoolDepositPublic", p).await;

    // a hidden deposit of account 0, shielded and rolled over first
    let env = || Envelope {
        valid_until: now() + 600,
        mode: 0,
        relayer: None,
        fee: "0".into(),
        fee_recipient: None,
    };
    let shield = conf.prepare_zether_shield(ZetherShield {
        signer: key0(&seed),
        chain: "anvil".into(),
        token: token.clone(),
        batch: "1".into(),
        to_ua: ua0.clone(),
        amount: "5000".into(),
        envelope: env(),
    });
    pool_self_relay(&sdk, &seed, shield.await.unwrap(), 3_000_000).await;
    let roll = conf.prepare_zether_roll_over(ZetherRollOver {
        signer: key0(&seed),
        chain: "anvil".into(),
        token: token.clone(),
        batch: "1".into(),
        ua: ua0.clone(),
        n: "1".into(),
        envelope: env(),
    });
    pool_self_relay(&sdk, &seed, roll.await.unwrap(), 3_000_000).await;
    let doors = conf.zether_anon_relayers("anvil".into(), token.clone());
    let p = conf.zether_anon_deposit_hidden(ZetherAnonDepositHidden {
        own_account: None,
        own_link: None,
        seed: seed.clone(),
        account: 0,
        chain: "anvil".into(),
        token: token.clone(),
        amount: "1000".into(),
        payee: None,
        confirmed: None,
        valid_until_block: block() + 1000,
        dummy: false,
        relayer: Some(doors.await.unwrap().remove(0)),
        auditor: None,
        table_bits: Some(18),
        bound_bits: Some(20),
        second_auditor: None,
    });
    gate.lands(&sdk, "mtxPoolDepositHidden", p.await.unwrap())
        .await;

    // each owner's scan finds its own notes
    let spendable = |s: &Arc<Sdk>, ua: &str, account| {
        let (c, r) = (s.confidential(), scan_of(ua, account));
        async move {
            let mut n = c.zether_anon_scan(r).await.unwrap().notes;
            n.retain(|n| n.state == ZetherAnonNoteState::Spendable);
            n
        }
    };
    let mine = spendable(&sdk, &me, None).await;
    assert_eq!(mine.len(), 2, "{mine:?}");
    let received = spendable(&sdk, &payee, None).await;
    assert_eq!(received.len(), 1, "{received:?}");
    assert_eq!(received[0].value, value("100"));
    let hidden = spendable(&sdk, &ua0, Some(0)).await;
    assert_eq!(hidden.len(), 1, "{hidden:?}");
    assert_eq!(hidden[0].value, value("1000"));

    // the public leg from an own note, the Zether leg from the received one
    let units = |a: &str| {
        let at = [
            "call",
            "--rpc-url",
            rpc,
            &token,
            "balanceOf(address)(uint256)",
            a,
        ];
        let b = cast(&at);
        b.split_whitespace().next().unwrap().parse::<u64>().unwrap()
    };
    let out = format!("0x{}", "77".repeat(20));
    let doors = conf.zether_anon_withdraw_relayers("anvil".into(), token.clone(), false);
    let doors = doors.await.unwrap();
    assert_eq!(doors[0].fee, PoolGate::FEE);
    let spend = |ua: &str, root, leg, to: &str, v: &str| ZetherAnonWithdraw {
        own_account: None,
        own_link: None,
        scan: scan_of(ua, None),
        note: ZetherAnonNoteRef::Root { root },
        position: root,
        leg,
        recipient: to.to_owned(),
        amount: v.into(),
        relayers: doors.clone(),
        payee: None,
        confirmed: None,
        change: None,
        valid_blocks: 256,
        second_auditor: None,
    };
    let w = spend(
        &me,
        mine[0].root,
        ZetherAnonLeg::Public,
        &padded(&out),
        "30",
    );
    let p = conf.zether_anon_withdraw(w).await.unwrap();
    let op = gate.lands(&sdk, "mtxPoolWithdraw", p).await;
    assert_eq!(units(&out), 30, "the public leg");
    let st = conf.zether_anon_withdraw_state(op.clone()).await.unwrap();
    assert_eq!(st.landed, [op]);
    let w = spend(&payee, received[0].root, ZetherAnonLeg::Zether, &ua1, "40");
    let p = conf.zether_anon_withdraw(w).await.unwrap();
    gate.lands(&sdk, "mtxPoolWithdraw", p).await;
    let credit = conf.zether_balance(ZetherBalanceRequest {
        seed: seed.clone(),
        account: 1,
        chain: "anvil".into(),
        token: token.clone(),
        pending: true,
        table_bits: Some(18),
        bound_bits: Some(20),
    });
    assert_eq!(credit.await.unwrap().amount, "40", "the Zether leg");

    // a hidden amount of the hidden deposit, read by its recipient alone
    let doors = conf.zether_anon_withdraw_relayers("anvil".into(), token.clone(), true);
    let p = conf.zether_anon_withdraw_hidden(ZetherAnonWithdrawHidden {
        own_account: None,
        own_link: None,
        scan: scan_of(&ua0, Some(0)),
        note: ZetherAnonNoteRef::Root {
            root: hidden[0].root,
        },
        position: hidden[0].position.unwrap(),
        recipient: ua1.clone(),
        y_rcpt: conf.zether_key(seed.clone(), 1).await.unwrap().y,
        amount: "250".into(),
        relayers: doors.await.unwrap(),
        auditor: None,
        payee: None,
        confirmed: None,
        change: None,
        valid_blocks: 256,
        second_auditor: None,
    });
    gate.lands(&sdk, "mtxPoolWithdrawHidden", p.await.unwrap())
        .await;
    let theirs = conf.zether_anon_scan(scan_of(&ua1, Some(1))).await.unwrap();
    assert_eq!(theirs.credits.len(), 1);
    assert_eq!(theirs.credits[0].amount, value("250"));

    // the other own note taken back whole
    let before = units(&holder);
    let p = conf.zether_anon_ragequit(ZetherAnonRagequit {
        own_account: None,
        scan: scan_of(&me, None),
        key: key0(&seed),
        note: ZetherAnonNoteRef::Root { root: mine[1].root },
        value: "100".into(),
        valid_until_block: block() + 1000,
    });
    gate.lands(&sdk, "mtxPoolRagequit", p.await.unwrap()).await;
    assert_eq!(units(&holder), before + 100, "the whole note");

    // a wallet of the same words, no state of this one: the same notes, by the chain alone
    let (fresh, id) = sdk_on(chain_profile).await;
    for (ua, account, left) in [
        (&me, None, vec![value("68")]),
        (&payee, None, vec![value("58")]),
        (&ua0, Some(0), vec![value("748")]),
    ] {
        let old = spendable(&sdk, ua, account).await;
        let r = ZetherAnonScanRequest {
            seed: id.clone(),
            ..scan_of(ua, account)
        };
        let mut new = fresh
            .confidential()
            .zether_anon_scan(r)
            .await
            .unwrap()
            .notes;
        new.retain(|n| n.state == ZetherAnonNoteState::Spendable);
        assert_eq!(new, old, "{ua}");
        let live: Vec<_> = new.into_iter().map(|n| n.live_value).collect();
        assert_eq!(live, left, "{ua}");
    }
}

/// `p`, no pool entry, self-relayed by the seed's EVM key 0 to its landing, at the app's own gas figure `gas`.
#[cfg(feature = "zether-anon")]
async fn pool_self_relay(sdk: &Arc<Sdk>, seed: &str, p: Arc<scaas_sdk::op::Prepared>, gas: u64) {
    let path = SubmitPath::SelfRelay { payer: key0(seed) };
    let q = sdk.op().quote_with_gas(p.clone(), path, gas).await;
    let op = sdk.op().submit(p, q.unwrap()).await.unwrap();
    landed(sdk, &op).await;
}

/// Zether anonymity L4 Task 34, over [`PoolGate`]: on a regulated token under `CHAIN_DERIVED`, whose `FREEZE` holder is an
/// `msig` UA (CTR-GOV-0038: any holder may be given the role at level 0), the holder excludes a deposit's label through the router; the depositor's
/// scan shows the note excluded, and its ragequit lands. UNAUDITED.
#[cfg(all(feature = "zether-anon", feature = "account", feature = "admin"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs anvil, forge, cast and smartcontracts/evm/lib (gate sdk-e2e)"]
async fn zether_anon_exclusion_then_ragequit_on_anvil() {
    use scaas_sdk::account::{msig_structure, AcceptMembership, MsigMemberArgs, MsigRegister};
    use scaas_sdk::admin::{exclusion::AnonExclusion, zether_anon::ZetherAnonExclude};
    use scaas_sdk::confidential::pool_deposit::ZetherAnonDepositPublic;
    use scaas_sdk::confidential::pool_notes::ZetherAnonNoteRef;
    use scaas_sdk::confidential::pool_ragequit::ZetherAnonRagequit;
    use scaas_sdk::confidential::{ZetherAnonNoteState, ZetherAnonScanRequest};
    use scaas_sdk::op::MsigSlot;
    const ED25519: u16 = 0x0102;
    let (_anvil, rpc) = anvil().await;
    let rpc = rpc.as_str();
    let port = rpc.rsplit(':').next().unwrap();
    let holder = funded_holder(rpc);
    let deployer = padded(DEPLOYER_ADDRESS);
    let dep = deploy(
        rpc,
        &format!("local-31337-{port}-testnet"),
        &[
            ("DEPLOY_ZETHER", "true"),
            ("DEPLOY_REGULATED", "true"),
            ("COMPLIANCE_ADMIN", &deployer),
        ],
    );
    let at = |k: &str| dep[k].as_str().unwrap().to_ascii_lowercase();
    let gate = PoolGate::new(rpc, &chain_uid_at(rpc)).await;
    let mut chain_profile = gate.chain_profile(rpc, &at("zether_registry"), &at("token_factory"));
    chain_profile.router = Some(at("governance_router"));
    let (sdk, seed) = sdk_on(chain_profile).await;
    let (conf, acc) = (sdk.confidential(), sdk.account());
    conf.zether_anon_load_reference("anvil".into())
        .await
        .unwrap();

    // the issuer: a 2-of-2 `msig`, both slots accepted
    let mut uas = vec![];
    for account in 21..23 {
        uas.push(register_with_sdk(&sdk, &seed, ED25519, account, false).await);
    }
    let member = |u: &String| MsigMemberArgs {
        kind: ED25519,
        id: u.clone(),
        weight: 1,
    };
    let s = msig_structure(uas.iter().map(member).collect(), 2).unwrap();
    let issuer = s.ua().unwrap();
    let write = acc.prepare_msig_register(MsigRegister {
        chain: "anvil".into(),
        structure: s.clone(),
        slots: vec![],
        payer: key0(&seed),
    });
    land_write(&sdk, write.await.unwrap()[0].clone()).await;
    let slot = |i: u16| {
        let id = &s.members[usize::from(i)].id;
        MsigSlot::Member {
            index: i,
            key: KeyRef::Ua {
                seed: seed.clone(),
                kind: ED25519,
                account: 21 + uas.iter().position(|u| u == id).unwrap() as u32,
                index: 0,
            },
        }
    };
    for i in [0, 1] {
        let w = acc.prepare_accept_membership(AcceptMembership {
            chain: "anvil".into(),
            ua: issuer.clone(),
            slot: slot(i),
            payer: key0(&seed),
        });
        land_write(&sdk, w.await.unwrap().expect("not accepted yet")).await;
    }

    // PAYABLE, FREEZE, PAUSE, KYC; the pool `CREATOR` and `CHAIN_DERIVED`
    let z = format!("0x{}", "00".repeat(32));
    let features = (1u64 | 1 << 5 | 1 << 7 | 1 << 28).to_string();
    let terms = format!("0x{}", "7e".repeat(32));
    let reg = format!("({},0,1,{terms},{z})", at("compliance_registry"));
    let pool = format!("(1,[100],1,false,1,{z},0)");
    let of = ["10", &features, &deployer, &issuer, &pool, &reg];
    let token = zether_token_of(rpc, &at("token_factory"), &holder, of);
    token.clone_into(&mut gate.token.lock().unwrap());

    let block = || -> u64 { cast(&["block-number", "--rpc-url", rpc]).parse().unwrap() };
    let p = conf.zether_anon_deposit_public(ZetherAnonDepositPublic {
        seed: seed.clone(),
        key: key0(&seed),
        chain: "anvil".into(),
        token: token.clone(),
        denomination: "100".into(),
        payee: None,
        confirmed: None,
        valid_until_block: block() + 1000,
        dummy: false,
        group: None,
        attestation: None,
        second_auditor: None,
    });
    gate.lands(&sdk, "mtxPoolDepositPublic", p.await.unwrap())
        .await;
    let scan = || ZetherAnonScanRequest {
        seed: seed.clone(),
        ua: padded(&holder),
        chain: "anvil".into(),
        token: token.clone(),
        account: None,
        table_bits: None,
        bound_bits: None,
        asp: None,
    };
    let note = conf.zether_anon_scan(scan()).await.unwrap().notes.remove(0);
    assert_eq!(note.state, ZetherAnonNoteState::Spendable);

    let admin = sdk.admin();
    let got = admin.zether_anon_exclude(ZetherAnonExclude {
        key: KeyRef::Msig {
            ua: issuer,
            slots: vec![slot(0), slot(1)],
        },
        chain: "anvil".into(),
        token: token.clone(),
        label: note.label.clone(),
        reference: format!("0x{}", "c5".repeat(32)),
        batch: "1".into(),
        envelope: Envelope {
            valid_until: now() + 600,
            mode: 0,
            relayer: None,
            fee: "0".into(),
            fee_recipient: None,
        },
    });
    let AnonExclusion::Router(p) = got.await.unwrap() else {
        panic!("a UA has no transaction of its own")
    };
    // two ed25519 members, each verified in software, over the path's 32 hashes: 5.9 M gas measured
    pool_self_relay(&sdk, &seed, p, 8_000_000).await;
    let after = conf.zether_anon_scan(scan()).await.unwrap().notes.remove(0);
    assert_eq!(
        (after.label, after.state),
        (note.label, ZetherAnonNoteState::Excluded)
    );
    let p = conf.zether_anon_ragequit(ZetherAnonRagequit {
        own_account: None,
        scan: scan(),
        key: key0(&seed),
        note: ZetherAnonNoteRef::Root { root: note.root },
        value: "100".into(),
        valid_until_block: block() + 1000,
    });
    gate.lands(&sdk, "mtxPoolRagequit", p.await.unwrap()).await;
}

/// CLI-SDK-0009: the quote of a role's grant and of a real holder's revoke, each by the reference table alone, is what `anvil` needs:
/// each is self-relayed at its quote and lands, in a fresh lane and in a used one. The revoke of a holder writes the holder's epoch and
/// clears its grant; the row was once measured on an account that held nothing.
#[cfg(all(feature = "zether", feature = "account", feature = "admin"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs anvil, forge, cast and smartcontracts/evm/lib (gate sdk-e2e)"]
async fn e2e_a_holders_revoke_lands_at_its_quote_on_anvil() {
    use scaas_sdk::admin::{UaGrantRole, UaRevokeRole};
    const MINTABLE: &str = "1";
    let (_anvil, rpc) = anvil().await;
    let rpc = rpc.as_str();
    let port = rpc.rsplit(':').next().unwrap();
    let holder = funded_holder(rpc);
    let name = format!("local-31337-{port}-testnet");
    let dep = deploy(rpc, &name, &[("DEPLOY_ZETHER", "true")]);
    let at = |k: &str| dep[k].as_str().unwrap().to_ascii_lowercase();
    let mut chain_profile = registry_profile(rpc, &at("zether_registry"), Some(1 << 24));
    chain_profile.router = Some(at("governance_router"));
    chain_profile.gas = with_tx(GasRows::default());
    let (sdk, seed) = sdk_on(chain_profile).await;

    // PAYABLE, MINTABLE; the holder's own key is the admin
    let z = format!("0x{}", "00".repeat(32));
    let off = format!("(2,[],0,false,0,{z},0)");
    let reg = format!("(0x{},0,0,{z},{z})", "00".repeat(20));
    let of = ["2", "3", &padded(&holder), &z, &off, &reg];
    let target = zether_token_of(rpc, &at("token_factory"), &holder, of);

    let envelope = || Envelope {
        valid_until: now() + 600,
        mode: 0,
        relayer: None,
        fee: "0".into(),
        fee_recipient: None,
    };
    let holds = |who: &str| {
        let call = "hasRole(uint8,bytes32)(bool)";
        cast(&["call", "--rpc-url", rpc, &target, call, MINTABLE, who]) == "true"
    };
    let admin = sdk.admin();
    // the grants use lane 1; the first revoke opens lane 2, the second finds it used
    for who in ["a1", "a2"] {
        let account = format!("0x{}{}", "00".repeat(12), who.repeat(20));
        let grant = admin.admin_ua_grant_role(UaGrantRole {
            signer: key0(&seed),
            chain: "anvil".into(),
            batch: "1".into(),
            target: target.clone(),
            bit: MINTABLE.into(),
            account: account.clone(),
            chain_uid: None,
            envelope: envelope(),
        });
        let s = self_relay(&sdk, &seed, grant.await.unwrap()).await;
        assert!(matches!(s, OpState::Landed { .. }), "the grant: {s:?}");
        assert!(holds(&account), "the revoke is a holder's");
        let revoke = admin.admin_ua_revoke_role(UaRevokeRole {
            signer: key0(&seed),
            chain: "anvil".into(),
            batch: "2".into(),
            target: target.clone(),
            bit: MINTABLE.into(),
            account: account.clone(),
            chain_uid: None,
            envelope: envelope(),
        });
        let s = self_relay(&sdk, &seed, revoke.await.unwrap()).await;
        assert!(matches!(s, OpState::Landed { .. }), "the revoke: {s:?}");
        assert!(!holds(&account));
    }
}

/// ZTX-0005 and ZTX-0033 on `anvil`, from the review to the landing: a regulated Zether token with a tax class of 10 % and a public
/// tax account, three Zether UAs registered through the SDK, the seller and the tax account with their payment KEM key. The buyer
/// shields 2000 and pays 500 with 50 of tax, the reference sealed to both receivers. The seller and the tax account read their own
/// credit and its reference, the balances are 1450, 500 and 50, and the buyer's list by its send counter holds the payment.
/// The payment KEM key is the Zether pool's, so it needs `zether-anon`.
#[cfg(all(feature = "zether-anon", feature = "account"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs anvil, forge, cast and smartcontracts/evm/lib (gate sdk-e2e)"]
async fn e2e_zether_tax_payment_on_anvil() {
    use scaas_sdk::account::{PaymentKemAttrs, RegisterAttrs};
    use scaas_sdk::confidential::{
        ZetherBalanceRequest, ZetherRollOver, ZetherShield, ZetherTaxCreditsRequest, ZetherTaxPay,
        ZetherTaxPayment, ZetherTaxReceiver, ZetherTaxReference, ZetherTaxSeal,
        ZetherTaxSentRequest,
    };
    use scaas_sdk::tax::invoice::TaxSentReference;
    const ZETHER: u16 = 0x0141;
    let (_anvil, rpc) = anvil().await;
    let rpc = rpc.as_str();
    let port = rpc.rsplit(':').next().unwrap();
    let holder = funded_holder(rpc);
    let deployer = padded(DEPLOYER_ADDRESS);
    let dep = deploy(
        rpc,
        &format!("local-31337-{port}-testnet"),
        &[
            ("DEPLOY_ZETHER", "true"),
            ("DEPLOY_REGULATED", "true"),
            ("COMPLIANCE_ADMIN", &deployer),
        ],
    );
    let at = |k: &str| dep[k].as_str().unwrap().to_ascii_lowercase();
    // PAYABLE, FREEZE, PAUSE, TAX, TAX_ACCOUNT; the deployer holds the issuer's seat, which sets the classes
    let features = (1u64 | 1 << 5 | 1 << 7 | 1 << 23 | 1 << 34).to_string();
    let z = format!("0x{}", "00".repeat(32));
    let terms = format!("0x{}", "7e".repeat(32));
    let reg = format!("(0x{},0,0,{terms},{deployer})", "00".repeat(20));
    let pool = format!("(2,[],0,false,0,{z},0)");
    let of = ["10", &features, &deployer, &deployer, &pool, &reg];
    let token = zether_token_of(rpc, &at("token_factory"), &holder, of);
    let mut chain_profile = registry_profile(rpc, &at("zether_registry"), None);
    chain_profile.factory = Some(at("token_factory"));
    // the reference table has no row of this payment's form (two legs, two envelopes, no auditor): it goes with the app's own
    // figure, which counts whole as regular gas, so this chain profile names no cap
    chain_profile.gas = with_tx(GasRows::default());
    chain_profile.gas_opt_in = vec!["reference".into()];
    let (sdk, seed) = sdk_on(chain_profile).await;
    let kem = || RegisterAttrs {
        pqz_key: false,
        kem: false,
        payment_kem: PaymentKemAttrs {
            zether_pool: true,
            pqz_pool: false,
        },
    };
    let buyer = register_with_sdk(&sdk, &seed, ZETHER, 0, false).await;
    let seller = register_attrs(&sdk, &seed, ZETHER, 1, kem()).await;
    let tax = register_attrs(&sdk, &seed, ZETHER, 2, kem()).await;
    let uid = chain_uid_at(rpc);
    let set = |sig: &str, args: &[&str]| {
        let to = ["send", "--rpc-url", rpc, "--private-key", DEPLOYER, &token];
        cast(&[&to[..], &[sig], args, &[&uid]].concat())
    };
    set("setConfTaxAccount(bytes32,bytes32)", &[&tax]);
    // class 1: a rate of its own, at least 10 %
    set(
        "setConfTaxClass(uint8,uint8,uint32,uint32,bool,uint64,bytes32)",
        &["1", "1", "100000", "0", "false", "0"],
    );

    let conf = sdk.confidential();
    let env = || Envelope {
        valid_until: now() + 600,
        mode: 0,
        relayer: None,
        fee: "0".into(),
        fee_recipient: None,
    };
    let lands = |p: Arc<scaas_sdk::op::Prepared>| {
        let (sdk, path) = (sdk.clone(), SubmitPath::SelfRelay { payer: key0(&seed) });
        async move {
            let what = p.entry();
            let ops = sdk.op();
            let q = ops.quote_with_gas(p.clone(), path, 24_000_000);
            let q = q.await.unwrap();
            let op = sdk.op().submit(p, q).await.unwrap();
            let s = follow(&sdk, op).await;
            assert!(matches!(s, OpState::Landed { .. }), "{what}: {s:?}");
        }
    };
    let p = conf.prepare_zether_shield(ZetherShield {
        signer: key0(&seed),
        chain: "anvil".into(),
        token: token.clone(),
        batch: "1".into(),
        to_ua: buyer.clone(),
        amount: "2000".into(),
        envelope: env(),
    });
    lands(p.await.unwrap()).await;
    let p = conf.prepare_zether_roll_over(ZetherRollOver {
        signer: key0(&seed),
        chain: "anvil".into(),
        token: token.clone(),
        batch: "1".into(),
        ua: buyer.clone(),
        n: "1".into(),
        envelope: env(),
    });
    lands(p.await.unwrap()).await;

    let head: u64 = cast(&["block-number", "--rpc-url", rpc]).parse().unwrap();
    let pay_no = format!("0x{}", "09".repeat(32));
    let r = ZetherTaxPayment {
        seed: seed.clone(),
        account: 0,
        chain: "anvil".into(),
        token: token.clone(),
        batch: "1".into(),
        payment: "invoice 9".into(),
        pay: ZetherTaxPay::Amounts {
            payee: seller.clone(),
            net: "500".into(),
            tax: "50".into(),
            class: 1,
        },
        hidden_fee: None,
        relayers: vec![],
        auditor: None,
        auditor_of: None,
        auditor_check: 0,
        reference: ZetherTaxReference {
            pay_no: Some(pay_no.clone()),
            seal: ZetherTaxSeal::PayeeAndTaxAccount,
            without: false,
        },
        valid_until_block: head + 1000,
        envelope: env(),
        read_with: vec![],
        table_bits: Some(18),
        bound_bits: Some(18),
        second_auditor: None,
    };
    let v = conf.zether_tax_review(r.clone(), None).await.unwrap();
    let p = conf.prepare_zether_tax_payment(r, v.confirm).await.unwrap();
    assert_eq!(p.entry(), "mtxConfidentialPayWithTax");
    lands(p).await;

    let mut salts = vec![];
    for (account, receiver, amount) in [
        (1, ZetherTaxReceiver::Payee, "500"),
        (2, ZetherTaxReceiver::TaxAccount, "50"),
    ] {
        let q = ZetherTaxCreditsRequest {
            seed: seed.clone(),
            account,
            chain: "anvil".into(),
            token: token.clone(),
            handled: 0,
            table_bits: Some(18),
            bound_bits: Some(18),
        };
        let got = conf.zether_tax_credits(q).await.unwrap();
        assert!(got.complete && got.refused.is_empty());
        let [c] = &got.credits[..] else {
            panic!("{} credits", got.credits.len());
        };
        assert_eq!((c.receiver, c.amount.as_str()), (receiver, amount));
        assert_eq!((c.from_ua.as_ref(), c.tax_class), (Some(&buyer), 1));
        assert_eq!((&c.payee, &c.tax_account), (&seller, &tax));
        let reference = c.reference.clone().expect("sealed to it");
        assert_eq!(reference.pay_no, pay_no);
        salts.push((reference.salt, c.pay_id.clone()));
    }
    assert_eq!(salts[0], salts[1], "one reference, one payId");
    for (account, pending, want) in [(0, false, "1450"), (1, true, "500"), (2, true, "50")] {
        let q = ZetherBalanceRequest {
            seed: seed.clone(),
            account,
            chain: "anvil".into(),
            token: token.clone(),
            pending,
            table_bits: Some(18),
            bound_bits: Some(18),
        };
        assert_eq!(conf.zether_balance(q).await.unwrap().amount, want);
    }
    let q = ZetherTaxSentRequest {
        seed: seed.clone(),
        account: 0,
        chain: "anvil".into(),
        token: token.clone(),
        from: 0,
        table_bits: Some(18),
        bound_bits: Some(18),
    };
    let got = conf.zether_tax_sent(q).await.unwrap();
    assert!(got.complete && got.refused.is_empty());
    let [s] = &got.payments[..] else {
        panic!("{} payments", got.payments.len());
    };
    assert_eq!((&*s.net, &*s.tax, &*s.hidden_fee), ("500", "50", "0"));
    assert_eq!((&s.payee, &s.tax_account), (&seller, &tax));
    for r in [&s.payee_reference, &s.tax_reference] {
        let TaxSentReference::Opened { reference } = r else {
            panic!("sealed to both")
        };
        assert_eq!((&reference.salt, &reference.pay_no), (&salts[0].0, &pay_no));
    }
}

#[cfg(all(feature = "dex", feature = "account"))]
const T_ORDER: &str =
    "address,uint256,uint256,uint256,uint256,address,address,bytes32,uint8,uint256,uint256,uint256";
#[cfg(all(feature = "dex", feature = "account"))]
const T_SIG: &str = "(bytes,bytes,(uint16,(uint16,bytes)[],bytes)[])";

/// A `UASig`'s JSON as `cast`'s tuple.
#[cfg(all(feature = "dex", feature = "account"))]
fn sig_tuple(v: &serde_json::Value) -> String {
    let s = |v: &serde_json::Value| v.as_str().unwrap().to_owned();
    let members = v["members"].as_array().map_or(vec![], |m| {
        m.iter()
            .map(|m| {
                assert!(m["members"].as_array().is_none_or(Vec::is_empty));
                format!("({},[],{})", m["index"], s(&m["sig"]))
            })
            .collect()
    });
    let part = |k: &str| v[k].as_str().unwrap_or("0x").to_owned();
    format!(
        "({},{},[{}])",
        part("keyData"),
        part("signature"),
        members.join(",")
    )
}

/// CLI-SDK-0041, test (ii), on `anvil`: a 2-of-3 `msig` of two devices. A trade order is prepared on both, signed on each,
/// placed at a gateway and settled there against a single key's order; a liquidity order of two SCaaS inputs is signed the same
/// way and executed. A second trade order is cancelled by `CancelUAOrder` and a second liquidity order by its input's lane, each
/// signed by the `msig`: both are closed on chain. The gateway is a fixture that keeps what was posted; the test matches it and
/// sends the plans itself: no node, no planner.
#[cfg(all(feature = "dex", feature = "account"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs anvil, forge, cast and smartcontracts/evm/lib (gate sdk-e2e)"]
async fn e2e_msig_orders_on_anvil() {
    use scaas_sdk::account::{msig_structure, AcceptMembership, MsigMemberArgs, MsigRegister};
    use scaas_sdk::dex::{
        CancelAll, CancelOrder, LiquidityOrder, LiquidityToken, OrderTerms, TradeOrder,
    };
    use scaas_sdk::op::MsigSlot;
    use serde_json::{json, Value};
    const ED25519: u16 = 0x0102;
    const ZERO: &str = "0x0000000000000000000000000000000000000000";
    let (_anvil, rpc) = anvil().await;
    let rpc = rpc.as_str();
    let port = rpc.rsplit(':').next().unwrap();
    let holder = funded_holder(rpc);
    let dep = deploy(
        rpc,
        &format!("local-31337-{port}-testnet"),
        &[("DEMO_SUPPLY", "1000000000000"), ("DEMO_HOLDER", &holder)],
    );
    let at = |k: &str| dep[k].as_str().unwrap().to_ascii_lowercase();
    let (a, b) = (at("demo_token"), at("demo_token_2"));
    let call = |to: &str, sig: &str, args: &[&str]| {
        cast(&[&["call", "--rpc-url", rpc, to, sig][..], args].concat())
    };
    let send = |to: &str, sig: &str, args: &[&str]| {
        let by = [
            "send",
            "--rpc-url",
            rpc,
            "--private-key",
            DEPLOYER,
            "--gas-limit",
            "15000000",
        ];
        cast(&[&by[..], &[to, sig], args].concat())
    };
    // what a call that must revert says
    let refused = |to: &str, sig: &str, args: &[&str]| {
        let by = [
            "call",
            "--rpc-url",
            rpc,
            "--from",
            DEPLOYER_ADDRESS,
            to,
            sig,
        ];
        let out = std::process::Command::new("cast")
            .args([&by[..], args].concat())
            .output()
            .unwrap();
        assert!(!out.status.success(), "{sig} did not revert");
        String::from_utf8_lossy(&out.stderr).into_owned()
    };
    let selector = |e: &str| cast(&["sig", e]).trim_start_matches("0x").to_owned();
    let says = |text: &str, e: &str| {
        let name = e.split('(').next().unwrap();
        assert!(
            text.contains(name) || text.contains(&selector(e)),
            "{e}: {text}"
        );
    };
    let deployer = padded(DEPLOYER_ADDRESS);
    let config = format!("({deployer},200000,{DEPLOYER_ADDRESS},false,0,{ZERO},0,0)");
    let config = cast(&[
        "abi-encode",
        "f((bytes32,uint32,address,bool,uint64,address,uint256,uint256))",
        &config,
    ]);
    let salt = format!("0x{}", "d0".repeat(32));
    let create = "createDex(uint64,bytes,bytes32)";
    let dex = call(
        &at("token_factory"),
        &format!("{create}(address)"),
        &["1", &config, &salt, "--from", DEPLOYER_ADDRESS],
    );
    let dex = dex.to_ascii_lowercase();
    send(&at("token_factory"), create, &["1", &config, &salt]);

    let posted: Arc<std::sync::Mutex<Vec<(String, Value)>>> = Arc::default();
    let (kept, uid) = (posted.clone(), chain_uid_at(rpc));
    let gateway = move |_: &str, path: &str, body: &[u8]| -> (u16, Vec<u8>) {
        let out = match path {
            "/v1/gateway" => {
                json!({"api": 1, "chains": [{"chain": 31337, "chain_key": "evm:31337", "chain_uid": uid,
                "family": "evm", "routes": ["dex"]}]})
            }
            _ => {
                let body = serde_json::from_slice(body).unwrap();
                kept.lock().unwrap().push((path.to_owned(), body));
                json!({"status": "queued"})
            }
        };
        (200, serde_json::to_vec(&out).unwrap())
    };
    let (url, _) = fake_http::serve(Arc::new(gateway)).await;
    let last = |route: &str| {
        let all = posted.lock().unwrap();
        let (path, body) = all.last().unwrap().clone();
        assert_eq!(path, format!("/v1/dex/{route}"));
        body
    };
    let mut chain_profile = registry_profile(rpc, &at("ua_registry"), Some(1 << 24));
    chain_profile.gateways = vec![endpoint(&url)];
    chain_profile.dexes = vec![scaas_sdk::ListedDex {
        address: dex.clone(),
        liquidity: true,
        position_readers: vec![],
    }];
    chain_profile.gas = with_tx(GasRows::default());
    // two devices of one seed: each has a store of its own
    let (sdk, seed) = sdk_on(chain_profile.clone()).await;
    let (other, other_seed) = sdk_on(chain_profile).await;

    let mut uas = vec![];
    for account in 20..23 {
        uas.push(register_with_sdk(&sdk, &seed, ED25519, account, false).await);
    }
    let member = |u: &String| MsigMemberArgs {
        kind: ED25519,
        id: u.clone(),
        weight: 1,
    };
    let s = msig_structure(uas.iter().map(member).collect(), 2).unwrap();
    let ua = s.ua().unwrap();
    let slot = |seed: &str, i: u16| {
        let id = &s.members[usize::from(i)].id;
        MsigSlot::Member {
            index: i,
            key: KeyRef::Ua {
                seed: seed.into(),
                kind: ED25519,
                account: 20 + uas.iter().position(|u| u == id).unwrap() as u32,
                index: 0,
            },
        }
    };
    let acc = sdk.account();
    let w = acc.prepare_msig_register(MsigRegister {
        chain: "anvil".into(),
        structure: s.clone(),
        slots: vec![],
        payer: key0(&seed),
    });
    land_write(&sdk, w.await.unwrap()[0].clone()).await;
    for i in [0, 1] {
        let w = acc.prepare_accept_membership(AcceptMembership {
            chain: "anvil".into(),
            ua: ua.clone(),
            slot: slot(&seed, i),
            payer: key0(&seed),
        });
        land_write(&sdk, w.await.unwrap().expect("not accepted yet")).await;
    }
    for t in [&a, &b] {
        send(t, "transferToUA(bytes32,uint256)", &[&ua, "100000"]);
    }
    let by = |slots: Vec<MsigSlot>| KeyRef::Msig {
        ua: ua.clone(),
        slots,
    };
    let signed = |member: String| MsigSlot::Signed { index: 1, member };
    let of = |t: &str, ua: &str| {
        let v = call(t, "balanceOfUA(bytes32)(uint256)", &[ua]);
        v.split(' ').next().unwrap().parse::<u64>().unwrap()
    };

    // a trade order: 1000 of A for 2000 of B, signed on two devices, placed, matched with the holder's, settled
    let until = now() + 600;
    let trade =
        |signer: KeyRef, sell: &str, receive: &str, amounts: [&str; 2], batch: &str| TradeOrder {
            signer,
            chain: "anvil".into(),
            sell_token: sell.into(),
            dex: dex.clone(),
            receive_token: receive.into(),
            amount: amounts[0].into(),
            receive_amount: amounts[1].into(),
            min_fill: amounts[0].into(),
            fee: "0".into(),
            relayer: ZERO.into(),
            destination: None,
            flags: 0,
            batch: batch.into(),
            nonce: Some("0".into()),
            valid_until: until,
        };
    let two_devices = async |batch: &str| {
        let there = trade(
            by(vec![slot(&other_seed, 1)]),
            &a,
            &b,
            ["1000", "2000"],
            batch,
        );
        let there = other.dex().prepare_trade_order(there).await.unwrap();
        let m = other.dex().member_sign_order(there.clone()).await.unwrap();
        let here = trade(
            by(vec![slot(&seed, 0), signed(m)]),
            &a,
            &b,
            ["1000", "2000"],
            batch,
        );
        let here = sdk.dex().prepare_trade_order(here).await.unwrap();
        assert_eq!((here.id(), here.review()), (there.id(), there.review()));
        let h = sdk.dex().place(here).await.unwrap();
        let body = last("orders");
        assert_eq!(body["auth"]["members"].as_array().unwrap().len(), 2);
        (h, body)
    };
    const ORDER: [&str; 13] = [
        "from",
        "receiveToken",
        "amount",
        "receiveAmount",
        "minFill",
        "fee",
        "relayer",
        "dex",
        "destination",
        "flags",
        "batch",
        "nonce",
        "validUntil",
    ];
    let text = |v: &Value| v.as_str().map_or_else(|| v.to_string(), str::to_owned);
    let zero32 = format!("0x{}", "00".repeat(32));
    // the DEX's leg of a posted order (shape 1), filled whole
    let leg = |body: &Value| {
        let o = &body["order"];
        let words: Vec<_> = ORDER.iter().map(|k| text(&o[k])).collect();
        let outside = format!("({ZERO},{ZERO},0,0,0,0,{ZERO},{ZERO},{ZERO},0,0,0,0)");
        format!(
            "({},1,{outside},({}),0x,{},{})",
            text(&body["sellToken"]),
            words.join(","),
            sig_tuple(&body["auth"]),
            text(&o["amount"])
        )
    };
    let t_leg = format!(
        "(address,uint8,(address,{}),(bytes32,{T_ORDER}),bytes,{T_SIG},uint256)",
        T_ORDER.replace("bytes32", "address")
    );
    let settle = format!("mtxSettle((bytes32,{t_leg},{t_leg}[])[])");
    let (h, taker) = two_devices("0").await;
    let maker = trade(key0(&seed), &b, &a, ["2000", "1000"], "0");
    let maker = sdk.dex().prepare_trade_order(maker).await.unwrap();
    sdk.dex().place(maker).await.unwrap();
    let plan = |taker: &Value| format!("[({zero32},{},[{}])]", leg(taker), leg(&last("orders")));
    send(&dex, &settle, &[&plan(&taker)]);
    assert_eq!((of(&a, &ua), of(&b, &ua)), (99_000, 102_000), "settled");
    let pulled = |h: &str| call(&a, "pulled(bytes32)(uint256)", &[h]);
    assert_eq!(pulled(&h), "1000");

    // another one, cancelled by the msig: closed, and no plan takes it
    let (h, taker) = two_devices("1").await;
    let o = &taker["order"];
    let t = |k: &str| text(&o[k]);
    let order = OrderTerms {
        from: t("from"),
        receive_token: t("receiveToken"),
        amount: t("amount"),
        receive_amount: t("receiveAmount"),
        min_fill: t("minFill"),
        fee: t("fee"),
        relayer: t("relayer"),
        dex: t("dex"),
        destination: t("destination"),
        flags: 0,
        batch: t("batch"),
        nonce: t("nonce"),
        valid_until: t("validUntil"),
    };
    let cancel = |signer: KeyRef| CancelOrder {
        signer,
        chain: "anvil".into(),
        sell_token: a.clone(),
        order: order.clone(),
    };
    let dex_of = other.dex();
    let there = dex_of.prepare_cancel_order(cancel(by(vec![slot(&other_seed, 1)])));
    let m = other.op().member_sign(there.await.unwrap()).await.unwrap();
    let dex_of = sdk.dex();
    let p = dex_of.prepare_cancel_order(cancel(by(vec![slot(&seed, 0), signed(m)])));
    let p = p.await.unwrap();
    let path = SubmitPath::SelfRelay { payer: key0(&seed) };
    let q = sdk.op().quote_with_gas(p.clone(), path, 4_000_000).await;
    let op = sdk.op().submit(p, q.unwrap()).await.unwrap();
    landed(&sdk, &op).await;
    assert_eq!(pulled(&h), "1000", "closed");
    let maker = trade(key0(&seed), &b, &a, ["2000", "1000"], "2");
    let maker = sdk.dex().prepare_trade_order(maker).await.unwrap();
    sdk.dex().place(maker).await.unwrap();
    says(
        &refused(&dex, &settle, &[&plan(&taker)]),
        "NothingSettled()",
    );
    assert_eq!(
        (of(&a, &ua), of(&b, &ua)),
        (99_000, 102_000),
        "nothing moved"
    );

    // a liquidity order: 50,000 of each into a pair, its LP token to the holder
    let mock = "test/liquidity/LiquidityMocks.sol:MockV2LiquidityPair";
    let pair = create_contract(rpc, mock, &[&a, &b]);
    let line = |token: &str, amount: &str| LiquidityToken {
        token: token.into(),
        amount: amount.into(),
    };
    let liquidity = |signer: KeyRef, batch: &str| LiquidityOrder {
        signer,
        chain: "anvil".into(),
        dex: dex.clone(),
        inputs: vec![line(&a, "50000"), line(&b, "50000")],
        outputs: vec![line(&pair, "48000")],
        position_manager: None,
        position_reader: None,
        position_in: "0".into(),
        position_pool: None,
        tick_lower: 0,
        tick_upper: 0,
        min_liquidity: "0".into(),
        recipient: Some(padded(&holder)),
        fee: "0".into(),
        relayer: ZERO.into(),
        flags: 0,
        batch: batch.into(),
        nonce: "0".into(),
        valid_until: until,
        extra_tokens: vec![],
        partial: false,
    };
    let two_devices = async |batch: &str| {
        let there = liquidity(by(vec![slot(&other_seed, 1)]), batch);
        let there = other.dex().prepare_liquidity_order(there).await.unwrap();
        let m = other.dex().member_sign_order(there.clone()).await.unwrap();
        let here = liquidity(by(vec![slot(&seed, 0), signed(m)]), batch);
        let here = sdk.dex().prepare_liquidity_order(here).await.unwrap();
        assert_eq!(here.id(), there.id());
        let got = sdk.dex().sign_order(here).await.unwrap();
        let (o, sig): (Value, Value) = (
            serde_json::from_str(&got.order).unwrap(),
            serde_json::from_str(&got.signature).unwrap(),
        );
        let tokens = |k: &str| {
            let all = o[k].as_array().unwrap().iter();
            let all: Vec<_> = all
                .map(|t| format!("({},{})", text(&t["token"]), text(&t["amount"])))
                .collect();
            format!("[{}]", all.join(","))
        };
        let words: Vec<_> = [
            "positionManager",
            "positionReader",
            "positionIn",
            "positionPool",
            "tickLower",
            "tickUpper",
            "minLiquidity",
            "recipient",
            "fee",
            "relayer",
            "flags",
            "batch",
            "nonce",
            "validUntil",
        ]
        .iter()
        .map(|k| text(&o[k]))
        .collect();
        let order = format!(
            "({},{},{},{})",
            text(&o["from"]),
            tokens("inputs"),
            tokens("outputs"),
            words.join(",")
        );
        format!("({zero32},{order},{},[50000,50000],0,[])", sig_tuple(&sig))
    };
    let add = format!(
        "mtxLiquidity((bytes32,(bytes32,(address,uint256)[],(address,uint256)[],address,address,uint256,bytes32,int24,\
         int24,uint128,bytes32,uint256,address,uint8,uint256,uint256,uint256),{T_SIG},uint256[],uint256,address[]),\
         (address,bytes)[])"
    );
    let give = cast(&["calldata", "transfer(address,uint256)", &pair, "50000"]);
    let mint = cast(&["calldata", "mint(address)", &dex]);
    let steps = format!("[({a},{give}),({b},{give}),({pair},{mint})]");
    let plan = two_devices("3").await;
    send(&dex, &add, &[&plan, &steps]);
    assert_eq!((of(&a, &ua), of(&b, &ua)), (49_000, 52_000), "both pulled");
    let lp = call(&pair, "balanceOf(address)(uint256)", &[&holder]);
    assert!(lp.split(' ').next().unwrap().parse::<u64>().unwrap() >= 48_000);

    // another one, closed by the lane of its first input
    let plan = two_devices("4").await;
    let lane = |signer: KeyRef| CancelAll {
        signer,
        chain: "anvil".into(),
        sell_token: a.clone(),
        dex: dex.clone(),
        batch: "4".into(),
        min_nonce: Some("1".into()),
    };
    let there = lane(by(vec![slot(&other_seed, 1)]));
    let m = other.dex().member_sign_cancel_all(there).await.unwrap();
    let here = lane(by(vec![slot(&seed, 0), signed(m)]));
    sdk.dex().cancel_all(here).await.unwrap();
    let body = last("cancel-all");
    send(
        &a,
        &format!("mtxInvalidateNonces(bytes32,uint256,uint256,{T_SIG})"),
        &[
            &text(&body["from"]),
            &text(&body["batch"]),
            &text(&body["minNonce"]),
            &sig_tuple(&body["auth"]),
        ],
    );
    says(
        &refused(&dex, &add, &[&plan, &steps]),
        "NonceInvalidated(bytes32)",
    );
    assert_eq!(
        (of(&a, &ua), of(&b, &ua)),
        (49_000, 52_000),
        "nothing moved"
    );
}
