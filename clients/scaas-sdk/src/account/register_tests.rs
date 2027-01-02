// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Plan T13 `pq_registration_split`: a PQ registration carrying its PQZ key's `pqzPop` (the `ua/portable.json` row
//! `mldsa65/n2304-kmax4096`, a real one) on the fake chain whose estimate grows with the calldata, driven here as both entries
//! drive it (`tests/account_ops.rs` `sponsored_pq_blob_split` drives it through a blob).
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::expect_used,
    clippy::panic
)]
// the fake chain of the integration tests, as `op::tests` takes it too (a test-only copy per module)
#[allow(clippy::duplicate_mod)]
#[path = "../../tests/common/fake_chain.rs"]
mod fake_chain;

use super::*;
use crate::vault::{ImportWords, MemoryStore};
use crate::{ChainProfile, EndpointConfig, Family, Finality, Limits, RuntimeChoice, SdkConfig};
use fake_chain::{fake, keccak_hex, serve, CHAIN_ID};
use scaas_ua::wallet::SecretBytes;
use zeroize::Zeroizing;

const REPO: &str = "bench hurt jump file august wise shallow faculty impulse spring exact slush thunder author capable act festival slice deposit sauce coconut afford frown better";
const REGISTRY: &str = "0x5ca00000000000000000000000000000000000a1";

fn sec(s: &str) -> Arc<SecretBytes> {
    Arc::new(SecretBytes::from_zeroizing(Zeroizing::new(s.as_bytes().to_vec())).unwrap())
}

/// The estimate: 400 gas per calldata byte (the input is hex, two characters a byte).
fn by_size(input: &str) -> u64 {
    input.len() as u64 * 200
}

#[tokio::test(flavor = "multi_thread")]
async fn pq_registration_split() {
    let v: Value = serde_json::from_str(
        &std::fs::read_to_string(format!(
            "{}/../../smartcontracts/vectors/ua/portable.json",
            env!("CARGO_MANIFEST_DIR")
        ))
        .unwrap(),
    )
    .unwrap();
    let row = v["registrations"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["name"] == "mldsa65/n2304-kmax4096")
        .unwrap()
        .clone();
    let ua: [u8; 32] = unhex(row["ua"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let chain = fake();
    {
        let mut c = chain.lock().unwrap();
        c.gas_of = Some(by_size);
        let sel = keccak_hex(b"isRegistered(bytes32)")[..10].to_string();
        c.answers
            .push((REGISTRY.into(), sel, format!("0x{}", "00".repeat(32))));
        // `address[3]`: the ML-DSA key's expanded-key cache complete (plan T13, owner 2026-11-19 T1)
        let sel = keccak_hex(b"expandedKeyOf(bytes32)")[..10].to_string();
        c.answers
            .push((REGISTRY.into(), sel, format!("0x{}", "11".repeat(96))));
    }
    let url = serve(chain.clone()).await;
    let chain_profile = ChainProfile {
        key: "local".into(),
        family: Family::Evm,
        chain_id: Some(CHAIN_ID),
        chain_uid: fake_chain::uid_of(&chain.lock().unwrap().genesis),
        rpc: vec![EndpointConfig {
            url,
            class: scaas_rpc::Class::Named,
            label: None,
            auth: None,
        }],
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
        gas_opt_in: vec![],
        dexes: vec![],
        wrappers: vec![],
        l1_fee: None,
        pinned_reads: true,
        #[cfg(feature = "zether-anon")]
        zether_pool: None,
        disabled_kinds: vec![],
        family_params: None,
    };
    let sdk = crate::Sdk::open(SdkConfig {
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
            vault_passphrase: sec("river-otter-7 ünï"),
        })
        .await
        .unwrap()
        .id;
    let payer = KeyRef::Native {
        seed,
        network: "evm".into(),
        index: 0,
    };
    let args = &row["args"];
    // the full call (~54 KB of calldata: ~22 M gas) is above the cap; without `pqzPop` (~24 KB: ~10 M) it fits: the registration without `pqzPop`, then `storePqzPop`
    let ws = writes(&sdk, "local", &payer, ua, args, None).await.unwrap();
    let entries: Vec<String> = ws.iter().map(|w| w.entry()).collect();
    assert_eq!(entries, ["register", "storePqzPop"]);
    let mut first = args.clone();
    first["pqzPop"] = json!("0x");
    assert_eq!(ws[0].calldata, registry_call("register", &first).unwrap());
    let store = json!({"ua": hex(&ua), "version": 0, "pqzPop": args["pqzPop"]});
    assert_eq!(
        ws[1].calldata,
        registry_call("storePqzPop", &store).unwrap()
    );
    assert_eq!(ws[1].landed, Landed::PqzPop(0));
    // a part still above the cap: `GasAboveTxCap`
    chain.lock().unwrap().gas_of = Some(|_| 20_000_000);
    assert!(matches!(
        writes(&sdk, "local", &payer, ua, args, None).await,
        Err(SdkError::GasAboveTxCap)
    ));
    // the control: a full call within the cap goes whole
    chain.lock().unwrap().gas_of = Some(|_| 1_000_000);
    let ws = writes(&sdk, "local", &payer, ua, args, None).await.unwrap();
    assert_eq!(ws.len(), 1);
    assert_eq!(ws[0].calldata, registry_call("register", args).unwrap());

    // M1 (review 2026-11-20): the first part landed, the app restarted, the key proved again (a hedged proof: other bytes,
    // another hash). The registry committed to the first proof's hash; the split kept that proof, so the second part is
    // prepared with it, never with the new one
    let pop = args["pqzPop"].as_str().unwrap();
    let committed = scaas_ua::keccak256(&unhex(pop).unwrap());
    {
        let mut c = chain.lock().unwrap();
        let reg = keccak_hex(b"isRegistered(bytes32)")[..10].to_string();
        c.answers.retain(|(_, d, _)| *d != reg);
        c.answers
            .push((REGISTRY.into(), reg, format!("0x{}01", "00".repeat(31))));
        let at = keccak_hex(b"pqzKeyAt(bytes32,uint64)")[..10].to_string();
        c.answers.push((
            REGISTRY.into(),
            at,
            format!(
                "0x{}{}{}",
                "00".repeat(32),
                &hex(&committed)[2..],
                "00".repeat(32)
            ),
        ));
        let of = keccak_hex(b"pqzPopOf(bytes32,uint64)")[..10].to_string();
        c.answers
            .push((REGISTRY.into(), of, format!("0x{}{}", word(0x20), word(0))));
    }
    let mut again = args.clone();
    let mut other = unhex(pop).unwrap();
    other[100] ^= 1;
    again["pqzPop"] = json!(hex(&other));
    let store = |p: &str| {
        registry_call(
            "storePqzPop",
            &json!({"ua": hex(&ua), "version": 0, "pqzPop": p}),
        )
        .unwrap()
    };
    let ws = writes(&sdk, "local", &payer, ua, &again, None)
        .await
        .unwrap();
    let entries: Vec<String> = ws.iter().map(|w| w.entry()).collect();
    assert_eq!(entries, ["storePqzPop"]);
    assert_eq!(
        ws[0].calldata,
        store(pop),
        "the kept proof, the one committed"
    );
    // nothing kept (another device): the new proof hashes otherwise, refused by name; the committed one itself is taken
    keep_pop(&sdk, "local", &ua, None).await.unwrap();
    assert!(matches!(
        writes(&sdk, "local", &payer, ua, &again, None).await,
        Err(SdkError::RegistrationPopInvalid)
    ));
    let ws = writes(&sdk, "local", &payer, ua, args, None).await.unwrap();
    assert_eq!(ws[0].calldata, store(pop));
}

/// A 32-byte word of `n` (hex, no prefix).
fn word(n: u64) -> String {
    format!("{n:064x}")
}

/// M5 (review 2026-11-20), F24: offsets from an RPC answer near `usize::MAX` are refused, never wrap or panic; the controls
/// read well-formed answers.
#[test]
fn record_offsets_added_checked() {
    let w = |n: u64| {
        let mut b = [0u8; 32];
        b[24..].copy_from_slice(&n.to_be_bytes());
        b.to_vec()
    };
    // `bytes`: offset, length, one word
    let ok = [w(0x20), w(1), vec![0xaa; 32]].concat();
    assert_eq!(record_holds(Landed::PqzPop(0), &ok), Some(true));
    let near = [w(u64::MAX - 8), w(1), vec![0xaa; 32]].concat();
    assert_eq!(record_holds(Landed::PqzPop(0), &near), None);
    let len_near = [w(0x20), w(u64::MAX - 8), vec![0xaa; 32]].concat();
    assert_eq!(record_holds(Landed::PqzPop(0), &len_near), None);
    // `(KemKey, bytes)` and `(KemKey, bytes32, bytes)`: the whole answer as the ABI writes it, the key's scheme deciding
    let words = |l: &[u64]| l.iter().flat_map(|n| w(*n)).collect::<Vec<u8>>();
    for (landed, head) in [
        (Landed::Kem(0), vec![0x40, 0xc0]),
        (Landed::PaymentKem(1, 1), vec![0x60, 7, 0xe0]),
    ] {
        let of = |scheme: u64| words(&[&head[..], &[scheme, 0x60, 0, 0, 0]].concat());
        assert_eq!(record_holds(landed, &of(1)), Some(true));
        assert_eq!(record_holds(landed, &of(0)), Some(false));
        // a word short, a word over, a scheme of more than one byte, an offset past the end or elsewhere
        let mut bad = vec![of(1)[..of(1).len() - 32].to_vec(), [of(1), w(0)].concat()];
        bad.push(of(0x101));
        for off in [u64::MAX - 8, 0x20] {
            bad.push([w(off), of(1)[32..].to_vec()].concat());
        }
        for (i, b) in bad.iter().enumerate() {
            assert_eq!(record_holds(landed, b), None, "{landed:?} {i}");
        }
    }
    // F24: a word index whose byte offset overflows is no word (the multiplication checked), beside its control
    assert!(super::word(&ok, 1).is_some(), "control: word 1");
    assert_eq!(
        super::word(&ok, usize::MAX / 16),
        None,
        "an index whose offset overflows"
    );
}

// ------------------------------------------------------------------ the registry writes' gas rows (owner 2026-11-20)

/// A chain row `(entry, kind)` at a fresh lane: `gas` whole, `regular` its regular part.
fn row(entry: &str, kind: &str, gas: u64, regular: u64) -> crate::GasBase {
    crate::GasBase {
        variant: None,
        per_item_also: None,
        entry: entry.into(),
        kind: kind.into(),
        fresh: true,
        gas,
        per_byte: None,
        save: None,
        fee_extra: None,
        ua_extra: None,
        per_item: None,
        regular: Some(regular),
    }
}

/// The SDK's figure of fixed-cost rows summing to `g` for a calldata of `len` bytes: the intrinsic cost and 64 gas a byte,
/// no margin (owner 2026-11-20, approved lowering the registry-write margin).
fn fig(g: u64, len: usize) -> u64 {
    g + 21_000 + 64 * len as u64
}

/// The rows of an ML-DSA-65 registration with its KEM key and PQZ key: the kind's, the KEM key's, the PQZ key's (with its
/// proof, or without: the first step), `storePqzPop`'s; `pqz_key_regular` the first step's PQZ part. Each form's rows cover
/// its estimate ([`by_form`]: 91 M over 90 M, 41 M over 40 M; review B-1: an estimate above them raises the regular bound).
fn reg_rows(pqz_key_regular: u64, store_regular: u64) -> Vec<crate::GasBase> {
    vec![
        row("register", "ua-0x0131", 5_000_000, 1_000_000),
        row("register", "kem", 1_000_000, 10_000),
        row("register", "pqz-pop", 85_000_000, 2_000_000),
        row("register", "pqz-key", 35_000_000, pqz_key_regular),
        row("storePqzPop", "pqz", 30_000_000, store_regular),
    ]
}

/// The estimate of a registration by its input: the full call (its proof in: ~56 KB) 90 M, `storePqzPop` (~30 KB) 10 M,
/// the call without the proof (~26 KB) 40 M.
fn by_form(input: &str) -> u64 {
    match input.len() {
        n if n > 100_000 => 90_000_000,
        n if n > 56_000 => 10_000_000,
        _ => 40_000_000,
    }
}

struct Reg {
    sdk: Arc<crate::Sdk>,
    chain: fake_chain::Fake,
    payer: KeyRef,
    ua: [u8; 32],
    args: Value,
}

/// The portable row `name` unregistered on a fake chain of block gas limit `block`, whose chain rows are `rows`, under
/// `tx_gas_cap` 2^24 and the default `Limits` (ARCH-POS-0033: the whole held to 66 % of the block, the regular to the cap).
async fn reg_setup(name: &str, block: u64, rows: Vec<crate::GasBase>) -> Reg {
    reg_setup_with(name, block, rows, Limits::default()).await
}

/// [`reg_setup`] under `limits`.
async fn reg_setup_with(name: &str, block: u64, rows: Vec<crate::GasBase>, limits: Limits) -> Reg {
    let v: Value = serde_json::from_str(
        &std::fs::read_to_string(format!(
            "{}/../../smartcontracts/vectors/ua/portable.json",
            env!("CARGO_MANIFEST_DIR")
        ))
        .unwrap(),
    )
    .unwrap();
    let r = v["registrations"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["name"] == name)
        .unwrap()
        .clone();
    let ua: [u8; 32] = unhex(r["ua"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let chain = fake();
    {
        let mut c = chain.lock().unwrap();
        c.block_gas_limit = block;
        c.gas_of = Some(by_form);
        let sel = keccak_hex(b"isRegistered(bytes32)")[..10].to_string();
        c.answers
            .push((REGISTRY.into(), sel, format!("0x{}", "00".repeat(32))));
        let sel = keccak_hex(b"expandedKeyOf(bytes32)")[..10].to_string();
        c.answers
            .push((REGISTRY.into(), sel, format!("0x{}", "11".repeat(96))));
    }
    let url = serve(chain.clone()).await;
    let chain_profile = ChainProfile {
        key: "local".into(),
        family: Family::Evm,
        chain_id: Some(CHAIN_ID),
        chain_uid: fake_chain::uid_of(&chain.lock().unwrap().genesis),
        rpc: vec![EndpointConfig {
            url,
            class: scaas_rpc::Class::Named,
            label: None,
            auth: None,
        }],
        rpc_policy: scaas_rpc::Policy::Failover,
        gateways: vec![],
        registry: Some(REGISTRY.into()),
        factory: None,
        router: None,
        finality: Finality::Finalized,
        tx_gas_cap: Some(1 << 24),
        tokens: vec![],
        gas: crate::op::gas::with_tx(crate::GasRows {
            base: rows,
            verify: vec![],
        }),
        max_valid_secs: None,
        verifiers: vec![],
        verifier_policy: scaas_rpc::Policy::Failover,
        #[cfg(feature = "pqz")]
        pqz_signers: vec![],
        gas_opt_in: vec![],
        dexes: vec![],
        wrappers: vec![],
        l1_fee: None,
        pinned_reads: true,
        #[cfg(feature = "zether-anon")]
        zether_pool: None,
        disabled_kinds: vec![],
        family_params: None,
    };
    let sdk = crate::Sdk::open(SdkConfig {
        chain_profiles: vec![chain_profile],
        store: MemoryStore::new(),
        authenticator: None,
        rp_id: None,
        runtime: RuntimeChoice::Adopt(tokio::runtime::Handle::current()),
        limits,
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
            vault_passphrase: sec("river-otter-7 ünï"),
        })
        .await
        .unwrap()
        .id;
    let payer = KeyRef::Native {
        seed,
        network: "evm".into(),
        index: 0,
    };
    let args = r["args"].clone();
    Reg {
        sdk,
        chain,
        payer,
        ua,
        args,
    }
}

const PQ: &str = "mldsa65/n2304-kmax4096";

/// ARCH-POS-0033: an app's lower `Limits::max_regular_gas` or `Limits::max_gas` holds a registration step as the chain's caps do:
/// (a)'s one transaction (regular `r`, whole `g`) goes in two steps under a regular cap of `r - 1` or a total cap of `g - 1`;
/// at `r` and `g` it stays one (the control).
#[tokio::test(flavor = "multi_thread")]
async fn pq_registration_held_to_the_app_limits() {
    let t = reg_setup(PQ, 200_000_000, reg_rows(300_000, 2_000_000)).await;
    let one = writes(&t.sdk, "local", &t.payer, t.ua, &t.args, None)
        .await
        .unwrap();
    let step = &one[0].registration_gas().unwrap().steps[0];
    let (r, g) = (step.regular_gas.unwrap(), step.gas.unwrap());
    for (d, n) in [(1, 2), (0, 1)] {
        for l in [
            Limits {
                max_regular_gas: Some(r - d),
                ..Limits::default()
            },
            Limits {
                max_gas: Some(g - d),
                ..Limits::default()
            },
        ] {
            let t = reg_setup_with(PQ, 200_000_000, reg_rows(300_000, 2_000_000), l.clone()).await;
            let ws = writes(&t.sdk, "local", &t.payer, t.ua, &t.args, None)
                .await
                .unwrap();
            assert_eq!(ws.len(), n, "{l:?}");
        }
    }
}

/// (a) An ML-DSA-65 registration with its PQZ key whose whole gas (the table's 91 M, over the node's 90 M) is above 2^24 and
/// whose regular gas (the table's) fits it, within 66 % of the block (200 M: 132 M): one transaction, quoted at the table's whole and
/// regular, not refused, and sent (the fake chain enforces EIP-7825 on the regular gas at the send).
#[tokio::test(flavor = "multi_thread")]
async fn pq_registration_one_transaction_above_2_24() {
    let t = reg_setup(PQ, 200_000_000, reg_rows(300_000, 2_000_000)).await;
    t.chain.lock().unwrap().regular_of = Some(|_| 9_000_000);
    let ws = writes(&t.sdk, "local", &t.payer, t.ua, &t.args, None)
        .await
        .unwrap();
    assert_eq!(ws.len(), 1, "one transaction");
    assert_eq!(ws[0].calldata, registry_call("register", &t.args).unwrap());
    let len = ws[0].calldata.len();
    let regular = fig(1_000_000 + 10_000 + 2_000_000, len);
    let whole = fig(91_000_000, len);
    assert!(regular <= 1 << 24 && whole > 90_000_000);
    let plan = ws[0].registration_gas().expect("the registration's plan");
    assert_eq!(plan.transactions, 1);
    assert_eq!(
        plan.steps,
        [StepGas {
            entry: "register".into(),
            gas: Some(whole),
            regular_gas: Some(regular),
        }]
    );
    assert_eq!(plan.total_gas, Some(whole));
    let q = t
        .sdk
        .account()
        .quote_registry_write(ws[0].clone())
        .await
        .unwrap()
        .expect("not stored yet");
    assert_eq!((q.gas_limit, q.regular_gas), (whole, regular));
    assert_eq!(
        q.gas_from.as_ref().map(|f| f.base.clone()),
        Some(crate::op::GasFrom::Chain),
        "the table's rows"
    );
    // review B-5: the quote handed back with its regular gas raised above the cap is refused at the submit
    let raised = crate::op::SubmitQuote {
        regular_gas: (1 << 24) + 1,
        ..q.clone()
    };
    assert_eq!(
        t.sdk
            .account()
            .submit_registry_write(ws[0].clone(), raised)
            .await
            .unwrap_err()
            .code(),
        "GasAboveTxCap"
    );
    // reviews R2-B-3, R2-B-4, R2-E-2: its gas raised above the block (200 M), or above 66 % of it (132 M, a registration step),
    // and its regular gas left 0 (read as the gas, 91 M, above 2^24): each refused at the submit
    for (gas_limit, regular_gas, why) in [
        (200_000_001, q.regular_gas, "GasAboveTxCap"),
        (132_000_001, q.regular_gas, "GasAboveBlockShare"),
        (q.gas_limit, 0, "GasAboveTxCap"),
    ] {
        let raised = crate::op::SubmitQuote {
            gas_limit,
            regular_gas,
            ..q.clone()
        };
        assert_eq!(
            t.sdk
                .account()
                .submit_registry_write(ws[0].clone(), raised)
                .await
                .map(|_| ())
                .map_err(|e| e.code()),
            Err(why),
            "{gas_limit} {regular_gas}"
        );
    }
    t.sdk
        .account()
        .submit_registry_write(ws[0].clone(), q)
        .await
        .unwrap();
    for _ in 0..50 {
        if !t.chain.lock().unwrap().sent.is_empty() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert_eq!(
        t.chain.lock().unwrap().sent.len(),
        1,
        "sent, and the chain took it"
    );
}

/// Wave-2 review B-1: a registry write whose estimate (95 M) is above its rows' figure (a's 91 M) is quoted at the estimate,
/// its regular bound the rows' plus the excess (gas the rows do not describe, of unknown kind), the base named `Estimate`, in
/// its plan as at its quote; the control (a's estimate of 90 M, under the rows) keeps the rows' regular bound.
#[tokio::test(flavor = "multi_thread")]
async fn registry_write_estimate_above_the_rows_raises_the_regular_bound() {
    let t = reg_setup(PQ, 200_000_000, reg_rows(300_000, 2_000_000)).await;
    t.chain.lock().unwrap().gas_of = Some(|_| 95_000_000);
    let ws = writes(&t.sdk, "local", &t.payer, t.ua, &t.args, None)
        .await
        .unwrap();
    let len = ws[0].calldata.len();
    let regular = fig(3_010_000, len) + 95_000_000 - fig(91_000_000, len);
    let step = &ws[0].registration_gas().unwrap().steps[0];
    assert_eq!(
        (step.gas, step.regular_gas),
        (Some(95_000_000), Some(regular))
    );
    let q = t
        .sdk
        .account()
        .quote_registry_write(ws[0].clone())
        .await
        .unwrap()
        .expect("not stored yet");
    assert_eq!((q.gas_limit, q.regular_gas), (95_000_000, regular));
    assert_eq!(
        q.gas_from.map(|f| f.base),
        Some(crate::op::GasFrom::Estimate)
    );
    t.chain.lock().unwrap().gas_of = Some(by_form);
    let q = t
        .sdk
        .account()
        .quote_registry_write(ws[0].clone())
        .await
        .unwrap()
        .expect("not stored yet");
    assert_eq!(
        (q.gas_limit, q.regular_gas),
        (fig(91_000_000, len), fig(3_010_000, len)),
        "the control: the rows"
    );
}

/// (b) The same registration on a block of 120 M: its whole 91 M is above 66 % of it (79.2 M): two steps, `register` without the proof
/// (the table's 41 M over the estimate's 40 M) then `storePqzPop` (the table's alone: it is not estimated before the first landed),
/// each quoted, the plan stating both and the total.
#[tokio::test(flavor = "multi_thread")]
async fn pq_registration_two_steps_above_the_block_share() {
    let t = reg_setup(PQ, 120_000_000, reg_rows(300_000, 2_000_000)).await;
    let ws = writes(&t.sdk, "local", &t.payer, t.ua, &t.args, None)
        .await
        .unwrap();
    let entries: Vec<String> = ws.iter().map(|w| w.entry()).collect();
    assert_eq!(entries, ["register", "storePqzPop"]);
    let (l1, l2) = (ws[0].calldata.len(), ws[1].calldata.len());
    let s1 = StepGas {
        entry: "register".into(),
        gas: Some(fig(41_000_000, l1)),
        regular_gas: Some(fig(1_310_000, l1)),
    };
    let s2 = StepGas {
        entry: "storePqzPop".into(),
        gas: Some(fig(30_000_000, l2)),
        regular_gas: Some(fig(2_000_000, l2)),
    };
    let total = s1.gas.unwrap() + s2.gas.unwrap();
    let plan = RegistrationGas {
        transactions: 2,
        steps: vec![s1, s2],
        total_gas: Some(total),
    };
    assert_eq!(ws[0].registration_gas(), Some(plan.clone()));
    assert_eq!(ws[1].registration_gas(), Some(plan), "both steps state it");
    let q = t
        .sdk
        .account()
        .quote_registry_write(ws[0].clone())
        .await
        .unwrap()
        .expect("not stored yet");
    assert_eq!(
        (q.gas_limit, q.regular_gas),
        (fig(41_000_000, l1), fig(1_310_000, l1))
    );
    // at its quote a step is held to 66 % of the block again: the chain's limit lowered to 60 M (41 M > 39.6 M)
    t.chain.lock().unwrap().block_gas_limit = 60_000_000;
    assert_eq!(
        t.sdk
            .account()
            .quote_registry_write(ws[0].clone())
            .await
            .unwrap_err()
            .code(),
        "GasAboveBlockShare"
    );
}

/// (c) A step that alone does not fit: the first above 66 % of the block (60 M: 41 M > 39.6 M) is `GasAboveBlockShare`; the
/// second's regular gas above 2^24 is `GasAboveTxCap`; nothing kept, nothing sent. The control: the same within both.
#[tokio::test(flavor = "multi_thread")]
async fn pq_registration_step_that_does_not_fit_refused() {
    let t = reg_setup(PQ, 60_000_000, reg_rows(300_000, 2_000_000)).await;
    assert_eq!(
        writes(&t.sdk, "local", &t.payer, t.ua, &t.args, None)
            .await
            .unwrap_err()
            .code(),
        "GasAboveBlockShare"
    );
    // a row of 15 M: with the calldata above 2^24, no margin needed (owner 2026-11-20; it was 12 M under the margin)
    let t = reg_setup(PQ, 120_000_000, reg_rows(300_000, 15_000_000)).await;
    assert_eq!(
        writes(&t.sdk, "local", &t.payer, t.ua, &t.args, None)
            .await
            .unwrap_err()
            .code(),
        "GasAboveTxCap"
    );
    assert!(
        t.sdk.registry_writes.lock().unwrap().is_empty(),
        "nothing kept"
    );
    assert!(t.chain.lock().unwrap().sent.is_empty(), "nothing sent");
    let t = reg_setup(PQ, 120_000_000, reg_rows(300_000, 2_000_000)).await;
    assert_eq!(
        writes(&t.sdk, "local", &t.payer, t.ua, &t.args, None)
            .await
            .unwrap()
            .len(),
        2,
        "the control"
    );
}

/// The block share's boundary (owner 2026-12-02: 66 % of the block gas limit, was 50 %): the one-transaction form of
/// whole `w` stays one transaction on the smallest block `b` whose 66 % (rounded down) reaches `w`, and splits on `b - 1`.
#[tokio::test(flavor = "multi_thread")]
async fn pq_registration_split_at_66_percent_of_the_block() {
    let t = reg_setup(PQ, 200_000_000, reg_rows(300_000, 2_000_000)).await;
    let w = fig(
        91_000_000,
        registry_call("register", &t.args).unwrap().len(),
    );
    let b = (w * 100).div_ceil(66);
    assert!(b * 66 / 100 == w && (b - 1) * 66 / 100 < w);
    for (block, n) in [(b, 1), (b - 1, 2)] {
        t.chain.lock().unwrap().block_gas_limit = block;
        let ws = writes(&t.sdk, "local", &t.payer, t.ua, &t.args, None)
            .await
            .unwrap();
        assert_eq!(ws.len(), n, "block {block}, whole {w}");
    }
}

/// Review A2-9: a registry write whose every handle the caller dropped is pruned at the next preparation; the writes still
/// held stay (twin).
#[tokio::test(flavor = "multi_thread")]
async fn dropped_registry_writes_are_pruned() {
    let t = reg_setup(PQ, 150_000_000, reg_rows(300_000, 2_000_000)).await;
    let n = || t.sdk.registry_writes.lock().unwrap().len();
    let first = writes(&t.sdk, "local", &t.payer, t.ua, &t.args, None)
        .await
        .unwrap();
    let kept = writes(&t.sdk, "local", &t.payer, t.ua, &t.args, None)
        .await
        .unwrap();
    assert_eq!(n(), first.len() + kept.len(), "both held");
    drop(first);
    let third = writes(&t.sdk, "local", &t.payer, t.ua, &t.args, None)
        .await
        .unwrap();
    assert_eq!(
        n(),
        kept.len() + third.len(),
        "the dropped ones pruned, the held ones kept"
    );
}

/// (d) A restart between the two steps: the registration landed, its proof not stored, `pqzKeyAt(ua, 0).pqzPopHash` its
/// commit (F22, M1): `storePqzPop` alone is prepared from the stored state, stated as the second of two, quoted from its
/// row (the regular the table's, the whole max(estimate, table)).
#[tokio::test(flavor = "multi_thread")]
async fn pq_registration_resumes_the_second_step() {
    let t = reg_setup(PQ, 150_000_000, reg_rows(300_000, 2_000_000)).await;
    let pop = t.args["pqzPop"].as_str().unwrap().to_string();
    let committed = scaas_ua::keccak256(&unhex(&pop).unwrap());
    {
        let mut c = t.chain.lock().unwrap();
        let reg = keccak_hex(b"isRegistered(bytes32)")[..10].to_string();
        c.answers.retain(|(_, d, _)| *d != reg);
        c.answers
            .push((REGISTRY.into(), reg, format!("0x{}01", "00".repeat(31))));
        let at = keccak_hex(b"pqzKeyAt(bytes32,uint64)")[..10].to_string();
        c.answers.push((
            REGISTRY.into(),
            at,
            format!(
                "0x{}{}{}",
                "00".repeat(32),
                &hex(&committed)[2..],
                "00".repeat(32)
            ),
        ));
        let of = keccak_hex(b"pqzPopOf(bytes32,uint64)")[..10].to_string();
        c.answers
            .push((REGISTRY.into(), of, format!("0x{}{}", word(0x20), word(0))));
    }
    let ws = writes(&t.sdk, "local", &t.payer, t.ua, &t.args, None)
        .await
        .unwrap();
    let entries: Vec<String> = ws.iter().map(|w| w.entry()).collect();
    assert_eq!(entries, ["storePqzPop"]);
    let l2 = ws[0].calldata.len();
    let s2 = StepGas {
        entry: "storePqzPop".into(),
        gas: Some(fig(30_000_000, l2).max(10_000_000)),
        regular_gas: Some(fig(2_000_000, l2)),
    };
    assert_eq!(
        ws[0].registration_gas(),
        Some(RegistrationGas {
            transactions: 2,
            steps: vec![s2.clone()],
            total_gas: s2.gas,
        })
    );
    let q = t
        .sdk
        .account()
        .quote_registry_write(ws[0].clone())
        .await
        .unwrap()
        .expect("not stored yet");
    assert_eq!(
        (Some(q.gas_limit), Some(q.regular_gas)),
        (s2.gas, s2.regular_gas)
    );
    // the resumed step held as at the split: its regular gas above the cap (a row of 15 M) refused, nothing kept
    let big = reg_setup(PQ, 150_000_000, reg_rows(300_000, 15_000_000)).await;
    big.chain.lock().unwrap().answers = t.chain.lock().unwrap().answers.clone();
    assert_eq!(
        writes(&big.sdk, "local", &big.payer, big.ua, &big.args, None)
            .await
            .unwrap_err()
            .code(),
        "GasAboveTxCap"
    );
    assert!(big.sdk.registry_writes.lock().unwrap().is_empty());
}

/// Spec §7 "One PQZ key, one UA": a registration somebody else submits (§7.1) is refused before its first write as well, in the one
/// transaction and in the split; the UA's own key is not.
#[tokio::test(flavor = "multi_thread")]
async fn a_blob_with_the_pqz_key_of_another_ua_is_refused() {
    for (block, steps) in [(200_000_000, 1), (120_000_000, 2)] {
        let t = reg_setup(PQ, block, reg_rows(300_000, 2_000_000)).await;
        let owned = |by: [u8; 32]| {
            let sel = keccak_hex(b"keyOwner(bytes32)")[..10].to_string();
            let mut c = t.chain.lock().unwrap();
            c.answers.retain(|(_, d, _)| *d != sel);
            c.answers.push((REGISTRY.into(), sel, hex(&by)));
        };
        let ask = || writes(&t.sdk, "local", &t.payer, t.ua, &t.args, None);
        owned([7; 32]);
        let e = ask().await.unwrap_err();
        assert!(matches!(&e, SdkError::RegistrationPqzKeyInUse(by) if *by == hex(&[7; 32])));
        assert!(t.sdk.registry_writes.lock().unwrap().is_empty());
        assert!(t.chain.lock().unwrap().sent.is_empty());
        owned(t.ua);
        assert_eq!(ask().await.unwrap().len(), steps);
    }
}

/// (e) A registration whose regular gas (the table's) is above the cap is refused at its quote, `GasAboveTxCap`, although the
/// node's estimate (40 M whole, all of it read as regular before) would not tell; the control quotes it at the table's.
#[tokio::test(flavor = "multi_thread")]
async fn registration_regular_above_the_cap_refused() {
    let mut rows = reg_rows(300_000, 2_000_000);
    // a regular row of 17 M, above 2^24 alone (it was 12 M under the margin, owner 2026-11-20)
    rows[0] = row("register", "ua-0x0131", 20_000_000, 17_000_000);
    let t = reg_setup("mldsa65#1", 150_000_000, rows).await;
    t.chain.lock().unwrap().gas_of = Some(|_| 1_000_000);
    let ws = writes(&t.sdk, "local", &t.payer, t.ua, &t.args, None)
        .await
        .unwrap();
    assert_eq!(ws.len(), 1);
    assert!(ws[0].registration_gas().is_none(), "no PQZ proof: no plan");
    assert_eq!(
        t.sdk
            .account()
            .quote_registry_write(ws[0].clone())
            .await
            .unwrap_err()
            .code(),
        "GasAboveTxCap"
    );
    let t = reg_setup("mldsa65#1", 150_000_000, reg_rows(300_000, 2_000_000)).await;
    t.chain.lock().unwrap().gas_of = Some(|_| 1_000_000);
    let ws = writes(&t.sdk, "local", &t.payer, t.ua, &t.args, None)
        .await
        .unwrap();
    let len = ws[0].calldata.len();
    let q = t
        .sdk
        .account()
        .quote_registry_write(ws[0].clone())
        .await
        .unwrap()
        .expect("not stored yet");
    assert_eq!(
        (q.gas_limit, q.regular_gas),
        (fig(5_000_000, len), fig(1_000_000, len))
    );
}

/// Controller call (owner auto-run 2026-11-19): every registry write form the SDK builds has its rows in the reference table,
/// so its regular gas is the table's, never the estimate's: `register` of each signing kind (a KEM key and a PQZ key, with
/// or without its proof, added), `registerWebAuthn`, `cacheExpandedKey` of ML-DSA-44 / -65, `setKemKey`, `storePqzPop`, and
/// the `msig` writes up to 16 members with EOA and derived slots; above the counts measured `GasCountUnknown`; a kind without
/// a row (`musig2`) and a slot of a kind without a verify row (a nested `msig`) give no figure.
#[test]
fn reference_rows_cover_every_registry_write() {
    let t = crate::GasTable::parse_own(crate::op::gas::reference_file()).unwrap();
    let opt = [crate::op::gas::REFERENCE.to_string()];
    let none = crate::GasRows::default();
    let fig = |rows: &[(&str, &str)], members: u64, signers: &[u16]| {
        let rows: Vec<(String, String)> = rows
            .iter()
            .map(|(e, k)| (e.to_string(), k.to_string()))
            .collect();
        crate::op::gas::registry_gas(
            &none,
            &opt,
            std::slice::from_ref(&t),
            &rows,
            members,
            signers,
            &crate::line::BY_PRECOMPILE,
            0,
        )
        .map(|f| f.map(|f| (f.gas, f.regular, f.from)))
    };
    let kinds = (0x0101..=0x0108).chain(0x0130..=0x0135).chain([0x0141]);
    for k in kinds {
        let base = format!("ua-{k:#06x}");
        let (g, r, from) = fig(&[("register", &base)], 0, &[]).unwrap().unwrap();
        assert!(r > 0 && r < g, "{base}: a regular part");
        assert_eq!(from.base, crate::op::GasFrom::Reference);
        for extra in ["kem", "pqz-key", "pqz-pop"] {
            let (g2, r2, _) = fig(&[("register", &base), ("register", extra)], 0, &[])
                .unwrap()
                .unwrap();
            assert!(g2 > g && r2 > r, "{base} + {extra}: added");
        }
    }
    for rows in [
        [("registerWebAuthn", "ua-0x0100")],
        [("cacheExpandedKey", "ua-0x0130")],
        [("cacheExpandedKey", "ua-0x0131")],
        [("setKemKey", "kem")],
        [("storePqzPop", "pqz")],
    ] {
        assert!(fig(&rows, 0, &[]).unwrap().is_some(), "{rows:?}");
    }
    for e in ["registerMsig", "acceptMembership", "updateMsig"] {
        let (g2, _, _) = fig(&[(e, "msig")], 2, &[0, 0]).unwrap().unwrap();
        let (g16, _, _) = fig(&[(e, "msig")], 16, &[0, 0]).unwrap().unwrap();
        assert!(g16 > g2, "{e}: counted by members");
        let (gd, _, from) = fig(&[(e, "msig")], 2, &[0, 0x0131]).unwrap().unwrap();
        assert!(gd > g2, "{e}: a derived slot adds its verify row");
        assert_eq!(from.verify, crate::op::GasFrom::Reference);
        assert_eq!(
            fig(&[(e, "msig")], 17, &[0]).map_err(|e| e.code()),
            Err("GasCountUnknown"),
            "{e}: above the counts measured"
        );
        assert!(
            fig(&[(e, "msig")], 2, &[0x0120]).unwrap().is_none(),
            "{e}: a nested msig slot"
        );
    }
    assert!(
        fig(&[("register", "ua-0x0110")], 0, &[]).unwrap().is_none(),
        "musig2: no row"
    );
    assert!(
        fig(&[("register", "ua-0x0101"), ("register", "nope")], 0, &[])
            .unwrap()
            .is_none(),
        "one row missing: no figure"
    );
}

/// A P-256 kind's own check in a registration or a payment KEM write, of a verifier on Solidity: the table's `solidity` row, dearer
/// by the checks the row holds (two entries: two), and ML-DSA-87's, its chat KEM key's too, of a verifier without a precompile: the
/// `cache` row; the chain's own row answers first, as measured there; no other kind's row changes.
#[test]
fn a_registrys_own_check_is_quoted_by_its_verifiers_path() {
    let t = crate::GasTable::parse_own(crate::op::gas::reference_file()).unwrap();
    let opt = [crate::op::gas::REFERENCE.to_string()];
    let none = crate::GasRows::default();
    let fig = |chain: &crate::GasRows, entry: &str, kind: &str, on: &[u16]| {
        let (rows, t) = ([(entry.into(), kind.into())], std::slice::from_ref(&t));
        let f = crate::op::gas::registry_gas(chain, &opt, t, &rows, 0, &[], on, 0);
        f.unwrap().unwrap()
    };
    let all = &crate::line::BY_PRECOMPILE[..];
    let verify = |k: u16, path: Option<&str>| {
        let mut of = t.rows.verify.iter().filter(|v| v.signer == k);
        let is = |v: &&crate::GasVerify| v.line.path.as_deref() == path && v.line.depth == 0;
        of.find(is).unwrap().gas
    };
    for (k, register, path) in [
        (0x0100, "registerWebAuthn", "solidity"),
        (0x0101, "register", "solidity"),
        (0x0134, "register", "cache"),
    ] {
        let more = verify(k, Some(path)) - verify(k, None);
        for (entry, kind, checks) in [
            ("setKemKey", "kem", 1),
            (register, "ua", 1),
            ("register", "payment-kem-one", 1),
            ("register", "payment-kem-two", 2),
            ("setPaymentKemKey", "payment-kem", 1),
        ] {
            if kind == "kem" && k != 0x0134 {
                continue; // no P-256 kind holds one
            }
            let kind = format!("{kind}-{k:#06x}");
            let (hard, soft) = (fig(&none, entry, &kind, all), fig(&none, entry, &kind, &[]));
            let (gas, regular) = (soft.gas - hard.gas, soft.regular - hard.regular);
            assert!(
                gas.abs_diff(checks * more) <= checks * 5_000,
                "{kind}: {gas}, {more}"
            );
            assert!(gas.abs_diff(regular) <= 1_000, "{kind}: {gas}, {regular}");
            let mut own = crate::GasRows::default();
            own.base.push(row(entry, &kind, 9_000, 8_000));
            let own = [all, &[]].map(|on| fig(&own, entry, &kind, on).gas);
            assert!(
                own[0] == own[1] && own[0] < hard.gas,
                "{kind}: the chain's own"
            );
            // the chain's own row of the path read before its row of none, on that path alone
            let mut both = crate::GasRows::default();
            both.base.push(row(entry, &kind, 9_000, 8_000));
            let soft = format!("{kind}-{path}");
            both.base.push(row(entry, &soft, 9_500, 8_500));
            let of = [all, &[]].map(|on| fig(&both, entry, &kind, on).gas);
            assert_eq!(of[1] - of[0], 500, "{kind}");
        }
    }
    // ML-DSA-87's parts are written on its cached path alone, each within the 2^24 a transaction may hold
    assert!(fig(&none, "cacheExpandedKey", "ua-0x0134", &[]).regular < 1 << 24);
    let other = |on| fig(&none, "register", "ua-0x0102", on);
    assert_eq!(other(all), other(&[]));
}

/// The rows a write's arguments name (`shape_of`): a PQ registration's kind, its KEM key (full or committed) and its PQZ
/// key with or without the proof; an `msig` registration's members and its `pop` slots' signers by the structure's kinds
/// (an EOA the native reference).
#[test]
fn registry_write_shapes() {
    let v: Value = serde_json::from_str(
        &std::fs::read_to_string(format!(
            "{}/../../smartcontracts/vectors/ua/portable.json",
            env!("CARGO_MANIFEST_DIR")
        ))
        .unwrap(),
    )
    .unwrap();
    let args = |name: &str| {
        v["registrations"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["name"] == name)
            .unwrap()["args"]
            .clone()
    };
    let rows = |s: GasShape| {
        s.rows
            .into_iter()
            .map(|(e, k)| format!("{e}:{k}"))
            .collect::<Vec<_>>()
    };
    let mut a = args(PQ);
    assert_eq!(
        rows(shape_of("register", &a)),
        ["register:ua-0x0131", "register:kem", "register:pqz-pop"]
    );
    a["pqzPop"] = json!("0x");
    a["attrs"]["kem"]["scheme"] = json!(0);
    assert_eq!(
        rows(shape_of("register", &a)),
        ["register:ua-0x0131", "register:pqz-key"]
    );
    a["attrs"]["kemPkHash"] = json!(format!("0x{}", "01".repeat(32)));
    assert_eq!(
        rows(shape_of("register", &a)),
        ["register:ua-0x0131", "register:kem", "register:pqz-key"]
    );
    assert_eq!(
        rows(shape_of("register", &args("mldsa65#1"))),
        ["register:ua-0x0131"]
    );
    assert_eq!(
        rows(shape_of("registerWebAuthn", &args("webauthn-p256"))),
        ["registerWebAuthn:ua-0x0100"]
    );
    // a write that stores a signature beside a KEM key: its row the signer's kind's, none without the kind
    a["attrs"]["paymentKems"] = json!([{}]);
    assert_eq!(
        rows(shape_of("register", &a))[2],
        "register:payment-kem-one-0x0131"
    );
    a["attrs"]["paymentKems"] = json!([{}, {}]);
    assert_eq!(
        rows(shape_of("register", &a))[2],
        "register:payment-kem-two-0x0131"
    );
    for (entry, args, want) in [
        (
            "setPaymentKemKey",
            json!({"family": 1}),
            "payment-kem-0x0133",
        ),
        ("setKemKey", json!({"version": 2}), "kem-0x0133"),
    ] {
        assert!(shape_of(entry, &args).rows.is_empty(), "{entry}: no kind");
        let of = rows(shape_by(entry, &args, Some(0x0133)));
        assert_eq!(of, [format!("{entry}:{want}")]);
    }
    let fill = shape_by("setKemKey", &json!({"version": 0}), Some(0x0131));
    assert_eq!(rows(fill), ["setKemKey:kem"], "a fill has no signature");
    let m = shape_of("registerMsig", &args("msig-pq/n2304-kmax4096"));
    assert_eq!((m.members, m.signers.clone()), (2, vec![0x0131, 0x0131]));
    let mut n = args("msig-pq-native");
    let slots = n["pop"].as_array().unwrap().len();
    n["structure"]["members"][0]["kind"] = json!(1);
    n["pop"][0]["index"] = json!(0);
    assert_eq!(
        shape_of("registerMsig", &n).signers[0],
        0,
        "an EOA slot: the native reference"
    );
    assert_eq!(shape_of("registerMsig", &n).signers.len(), slots);
    assert!(
        shape_of("mtxPay", &a).rows.is_empty(),
        "not a registry write"
    );
}

/// The round's merge review A3 (§12, CTR-UA-0065): a registry write goes where it belongs on the bound registry's line: a key
/// write (`setKemKey`, the payment KEM record and request, `acceptMembership`, `updateMsig`) to the UA's holder, a PQZ write to its PQZ home (the holder where
/// it has none), `registerMsig` to the bound registry, a registration of a kind the bound registry carries verify-only
/// refused (`RegistrationVerifyOnly`); a UA no generation holds yet the bound registry. F2 (review A-7): the line is read
/// (generation 3 over 2 over 1); a holder or a home off it, a line that is not consecutive and a `holderOf` revert are errors,
/// never the bound registry.
#[tokio::test(flavor = "multi_thread")]
async fn write_targets_follow_the_line() {
    const G1: &str = "0x5ca00000000000000000000000000000000000b1";
    const G2: &str = "0x5ca00000000000000000000000000000000000b2";
    let ua = [7u8; 32];
    let chain = fake();
    let url = serve(chain.clone()).await;
    let p = ChainProfile {
        key: "local".into(),
        family: Family::Evm,
        chain_id: Some(CHAIN_ID),
        chain_uid: fake_chain::uid_of(&chain.lock().unwrap().genesis),
        rpc: vec![EndpointConfig {
            url,
            class: scaas_rpc::Class::Named,
            label: None,
            auth: None,
        }],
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
        gas_opt_in: vec![],
        dexes: vec![],
        wrappers: vec![],
        l1_fee: None,
        pinned_reads: true,
        #[cfg(feature = "zether-anon")]
        zether_pool: None,
        disabled_kinds: vec![],
        family_params: None,
    };
    let sdk = crate::Sdk::open(SdkConfig {
        chain_profiles: vec![p],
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
    let (bound, pool) = crate::line::bound(&sdk, "local").unwrap();
    let t = |entry: &'static str, kind: Option<u16>| {
        let pool = pool.clone();
        async move { crate::line::write_target(&pool, bound, entry, ua, kind).await }
    };
    // control: the bound registry, a generation 1, holds the UA (the fake's default): the bound registry
    assert_eq!(t("setKemKey", None).await.unwrap(), bound);
    assert_eq!(t("storePqzPop", None).await.unwrap(), bound);
    // the line: the bound registry generation 3 over G2 over G1
    let gen = keccak_hex(b"generation()")[..10].to_string();
    let pred = keccak_hex(b"predecessor()")[..10].to_string();
    let word = |a: &str| format!("0x{:0>64}", a.trim_start_matches("0x"));
    for (r, g, p) in [(REGISTRY, 3, G2), (G2, 2, G1), (G1, 1, "0x0")] {
        let mut c = chain.lock().unwrap();
        c.answers
            .push((r.into(), gen.clone(), format!("0x{g:064x}")));
        c.answers.push((r.into(), pred.clone(), word(p)));
    }
    // holderOf(ua) = (G1, 0x0131, G2)
    let mut a = String::from("0x");
    a.push_str(&format!("{:0>64}", &G1[2..]));
    a.push_str(&format!("{:064x}", 0x0131));
    a.push_str(&format!("{:0>64}", &G2[2..]));
    let sel = keccak_hex(b"holderOf(bytes32)")[..10].to_string();
    chain
        .lock()
        .unwrap()
        .answers
        .push((REGISTRY.into(), format!("{sel}{}", "07".repeat(32)), a));
    let g1: Address = G1.parse().unwrap();
    let g2: Address = G2.parse().unwrap();
    for e in [
        "setKemKey",
        "setPaymentKemKey",
        "setPaymentRequest",
        "acceptMembership",
        "updateMsig",
    ] {
        assert_eq!(t(e, None).await.unwrap(), g1, "{e}: the holder");
    }
    for e in ["storePqzPop", "setPqzKey"] {
        assert_eq!(t(e, None).await.unwrap(), g2, "{e}: the PQZ home");
    }
    assert_eq!(t("registerMsig", None).await.unwrap(), bound);
    // F2 (A-7): a home off the line, a holder off it, a broken line and a revert are errors, never the bound registry
    let set_holder = |h: &str, home: &str| {
        let mut c = chain.lock().unwrap();
        c.answers.retain(|(_, d, _)| !d.starts_with(&sel));
        c.answers.push((
            REGISTRY.into(),
            format!("{sel}{}", "07".repeat(32)),
            format!("{}{:064x}{}", word(h), 0x0131, &word(home)[2..]),
        ));
    };
    let off = "0x5ca00000000000000000000000000000000000b9";
    set_holder(G1, off);
    assert!(t("storePqzPop", None).await.is_err(), "a home off the line");
    set_holder(off, G2);
    assert!(t("setKemKey", None).await.is_err(), "a holder off the line");
    set_holder(G1, G2);
    assert_eq!(t("setKemKey", None).await.unwrap(), g1, "the control again");
    let gen_of = |r: &str, g: u64| {
        let mut c = chain.lock().unwrap();
        c.answers.retain(|(x, d, _)| !(x == r && *d == gen));
        c.answers
            .push((r.into(), gen.clone(), format!("0x{g:064x}")));
    };
    gen_of(G2, 1);
    assert!(
        t("setKemKey", None).await.is_err(),
        "a line that is not consecutive"
    );
    gen_of(G2, 2);
    chain
        .lock()
        .unwrap()
        .answers
        .retain(|(_, d, _)| !d.starts_with(&sel));
    chain.lock().unwrap().call_revert = true;
    assert!(t("setKemKey", None).await.is_err(), "a holderOf revert");
    chain.lock().unwrap().call_revert = false;
    // the bound registry its own kindHome (the fake's default): registered there; another home: refused
    assert_eq!(t("register", Some(0x0131)).await.unwrap(), bound);
    chain
        .lock()
        .unwrap()
        .kind_home
        .insert(REGISTRY.into(), G1.into());
    assert!(matches!(
        t("register", Some(0x0131)).await,
        Err(SdkError::RegistrationVerifyOnly)
    ));
}

/// Owner 2026-11-20 (approved lowering the registry-write margin): a registry write is quoted as measured where its row is
/// fixed cost, with the intrinsic cost and 64 gas a calldata byte; the margin stays on a base row of a data-dependent kind
/// (ed25519 `0x0102`, FN-DSA `0x0132` / `0x0135`: its PoP's verify) and on a slot's verify row of one, regular bound included.
#[test]
fn registry_margin_on_the_data_dependent_parts_only() {
    let v = |signer: u16, gas: u64| crate::GasVerify {
        signer,
        gas,
        sig_bytes: 0,
        margin: 0,
        per_item: None,
        line: Default::default(),
    };
    let chain = crate::op::gas::with_tx(crate::GasRows {
        base: vec![
            row("register", "ua-0x0131", 1_000_000, 100_000),
            row("register", "ua-0x0132", 2_000_000, 200_000),
            row("register", "ua-0x0102", 400_000, 40_000),
            row("registerMsig", "msig", 500_000, 50_000),
        ],
        verify: vec![v(0x0131, 100_000), v(0x0102, 300_000), v(0x0135, 900_000)],
    });
    let q = |rows: &[(&str, &str)], signers: &[u16]| {
        let rows: Vec<(String, String)> = rows
            .iter()
            .map(|(e, k)| (e.to_string(), k.to_string()))
            .collect();
        let f = crate::op::gas::registry_gas(
            &chain,
            &[],
            &[],
            &rows,
            2,
            signers,
            &crate::line::PQ_VERIFY,
            100,
        )
        .unwrap()
        .unwrap();
        (f.gas, f.regular)
    };
    let plain = |g: u64| g + 21_000 + 64 * 100;
    let m = crate::op::gas::with_margin;
    // a fixed-cost row: as measured
    assert_eq!(
        q(&[("register", "ua-0x0131")], &[]),
        (plain(1_000_000), plain(100_000))
    );
    // FN-DSA-512's and ed25519's rows keep the margin; the intrinsic cost and the calldata do not take it
    assert_eq!(
        q(&[("register", "ua-0x0132")], &[]),
        (plain(0) + m(2_000_000), plain(0) + m(200_000))
    );
    assert_eq!(
        q(&[("register", "ua-0x0102")], &[]),
        (plain(0) + m(400_000), plain(0) + m(40_000))
    );
    // msig: a fixed slot's verify row as measured, a data-dependent slot's with the margin (a verify row whole)
    assert_eq!(
        q(&[("registerMsig", "msig")], &[0x0131, 0x0102, 0x0135]),
        (
            plain(500_000 + 100_000) + m(300_000 + 900_000),
            plain(50_000 + 100_000) + m(300_000 + 900_000)
        )
    );
}

/// A signing slot of a kind without a verify row on the registry's path (an ML-DSA key on its cache) is quoted at the regular
/// part of the kind's own registration, one check in it; with a verify row, by that row; a kind with neither has no figure.
/// The payment KEM rows of a data-dependent kind carry the margin.
#[test]
fn a_slot_without_a_verify_row_by_its_registration() {
    let v = |signer: u16, gas: u64| crate::GasVerify {
        signer,
        gas,
        sig_bytes: 0,
        margin: 0,
        per_item: None,
        line: Default::default(),
    };
    let chain = crate::op::gas::with_tx(crate::GasRows {
        base: vec![
            row("register", "ua-0x0131", 9_000_000, 700_000),
            row("registerMsig", "msig", 500_000, 50_000),
            row("setPaymentKemKey", "payment-kem-0x0132", 200_000, 20_000),
            row("setPaymentKemKey", "payment-kem-0x0131", 200_000, 20_000),
        ],
        verify: vec![v(0x0133, 100_000)],
    });
    let q = |entry: &str, kind: &str, signers: &[u16]| {
        let rows = [(entry.to_string(), kind.to_string())];
        let none = &[];
        crate::op::gas::registry_gas(&chain, none, &[], &rows, 0, signers, &[], 0)
            .unwrap()
            .map(|f| (f.gas, f.regular))
    };
    let (g, r) = q("registerMsig", "msig", &[]).unwrap();
    let with = |k| q("registerMsig", "msig", &[k]);
    assert_eq!(with(0x0131), Some((g + 700_000, r + 700_000)));
    assert_eq!(with(0x0133), Some((g + 100_000, r + 100_000)));
    assert_eq!(with(0x0134), None);
    // the registration of a P-256 slot on the path its verifier runs
    let mut p256 = chain.clone();
    for (kind, regular) in [("ua-0x0101", 30_000), ("ua-0x0101-solidity", 280_000)] {
        p256.base.push(row("register", kind, 1_000_000, regular));
    }
    let slot = |on: &[u16]| {
        let rows = [("registerMsig".to_string(), "msig".to_string())];
        let f = crate::op::gas::registry_gas(&p256, &[], &[], &rows, 0, &[0x0101], on, 0);
        f.unwrap().unwrap().regular
    };
    assert_eq!(slot(&[0x0101]), r + 30_000);
    assert_eq!(slot(&[]), r + 280_000);
    let pay = |k: &str| q("setPaymentKemKey", k, &[]).unwrap().0;
    let [fixed, dependent] = ["payment-kem-0x0131", "payment-kem-0x0132"].map(pay);
    assert_eq!(dependent, fixed + 100_000, "half the row more");
}

/// Owner 2026-11-20 (approved lowering the registry-write margin): the reference table's quote of the M20 registration (an
/// ML-DSA-65 UA with its PQZ key, no KEM key) never below the gas the local Nethermind copy used
/// (`runs/2026-11-20-m20-nethermind-summary.txt`): `register` without the proof 38,807,855, `storePqzPop` 50,603,833, the one
/// transaction at least their sum; and it fits one transaction on a block of 200 M (whole <= 100 M, regular <= 2^24).
#[test]
fn registry_quote_never_below_the_m20_receipts() {
    let t = crate::GasTable::parse_own(crate::op::gas::reference_file()).unwrap();
    let opt = [crate::op::gas::REFERENCE.to_string()];
    let none = crate::GasRows::default();
    let v: Value = serde_json::from_str(
        &std::fs::read_to_string(format!(
            "{}/../../smartcontracts/vectors/ua/portable.json",
            env!("CARGO_MANIFEST_DIR")
        ))
        .unwrap(),
    )
    .unwrap();
    let r = v["registrations"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["name"] == PQ)
        .unwrap();
    let mut a = r["args"].clone();
    a["attrs"]["kem"] =
        json!({"scheme": 0, "mlkemEk": "0x", "x25519": format!("0x{}", "00".repeat(32))});
    let quote = |entry: &str, args: &Value| {
        let cd = registry_call(entry, args).unwrap();
        let s = shape_of(entry, args);
        assert!(!s.rows.iter().any(|(_, k)| k == "kem"), "no KEM key");
        crate::op::gas::registry_gas(
            &none,
            &opt,
            std::slice::from_ref(&t),
            &s.rows,
            s.members,
            &s.signers,
            &crate::line::PQ_VERIFY,
            cd.len(),
        )
        .unwrap()
        .unwrap()
    };
    let (used1, used2) = (38_807_855u64, 50_603_833u64);
    let one = quote("register", &a);
    let mut first = a.clone();
    first["pqzPop"] = json!("0x");
    let r1 = quote("register", &first);
    let store = json!({"ua": r["ua"], "version": 0, "pqzPop": a["pqzPop"]});
    let r2 = quote("storePqzPop", &store);
    let above = |q: u64, used: u64| q * 1_000 / used;
    println!(
        "register {} / {used1} (x{}e-3), storePqzPop {} / {used2} (x{}e-3), one transaction {} regular {} / {} (x{}e-3)",
        r1.gas,
        above(r1.gas, used1),
        r2.gas,
        above(r2.gas, used2),
        one.gas,
        one.regular,
        used1 + used2,
        above(one.gas, used1 + used2)
    );
    assert!(r1.gas >= used1, "register below its receipt");
    assert!(r2.gas >= used2, "storePqzPop below its receipt");
    assert!(one.gas >= used1 + used2, "one transaction below the two");
    assert!(
        one.gas <= 100_000_000 && one.regular <= 1 << 24,
        "one transaction on a block of 200 M"
    );
}

/// KEM key rotation (owner 2026-11-22): the `setKemKey` arguments of version 1 pass the registry's check as `scaas-ua` runs
/// it (`check_kem_record`, `UARegistry.setKemKey`'s order) and encode as the registry's row (`registry_call`); the key is the
/// wallet's version-1 KEM key, not version 0's; the twin (one signature byte changed) is refused; version 0 and a kind that
/// holds no KEM key are `Argument`.
#[test]
fn set_kem_key_args_pass_the_registry_check() {
    use scaas_ua::wallet::{Signer, Wallet};
    let w = Wallet::from_mnemonic(REPO, "").unwrap();
    let k = w.ua_key(0x0132, 0, 0).unwrap();
    let ua = k.ua().unwrap();
    let scaas_ua::wallet::KeyRef::Ua { kind, key_data } = k.key_ref() else {
        panic!()
    };
    let a = set_kem_key_args(&k, 1).unwrap();
    let kem_pk = [
        vec![1u8],
        unhex(a["kem"]["mlkemEk"].as_str().unwrap()).unwrap(),
        unhex(a["kem"]["x25519"].as_str().unwrap()).unwrap(),
    ]
    .concat();
    assert_eq!(kem_pk, k.kem_key(1).unwrap().kem_pk());
    assert_ne!(kem_pk, k.kem_key(0).unwrap().kem_pk());
    assert_eq!(a["version"], 1);
    assert_eq!(a["ua"], hex(&ua));
    assert_eq!(a["sig"]["keyData"], "0x");
    let sig = unhex(a["sig"]["signature"].as_str().unwrap()).unwrap();
    let none = |_: [u8; 32]| None;
    assert!(
        scaas_ua::ua_portable::check_kem_record(kind, &key_data, &ua, 1, &kem_pk, &sig, &none)
            .is_ok()
    );
    let mut twin = sig.clone();
    twin[5] ^= 1;
    assert!(scaas_ua::ua_portable::check_kem_record(
        kind, &key_data, &ua, 1, &kem_pk, &twin, &none
    )
    .is_err());
    assert!(registry_call("setKemKey", &a).is_ok());
    assert!(matches!(set_kem_key_args(&k, 0), Err(SdkError::Argument)));
    let secp = w.ua_key(0x0108, 0, 0).unwrap();
    assert!(matches!(
        set_kem_key_args(&secp, 1),
        Err(SdkError::Argument)
    ));
}
