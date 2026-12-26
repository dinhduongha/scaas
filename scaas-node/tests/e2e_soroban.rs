//! cargo test --test e2e_soroban -- --ignored --nocapture
//!
//! Needs a running `stellar/quickstart` (core + rpc + friendbot) and the stellar CLI ≥ 30 — env `STELLAR_URL` (the RPC),
//! `STELLAR_PASSPHRASE`, `STELLAR_FRIENDBOT`, `STELLAR_BIN` (defaults in `soroban_common`: the local quickstart) — and
//! the `wasm32v1-none` target. `smartcontracts/soroban/scripts/e2e-local.sh` runs this file too.
//! Chứng minh trên ledger thật với contract thật (R65, R62):
//! 1. hai lane từ mnemonic 24 từ; chủ thể là ví seed `m/44'/148'/9'` (R32) chỉ KÝ auth entry, không gửi tx;
//! 2. anti-lock: X (token 1) bị giữ, Y (token 2) qua `lane_step` thành công, rồi X thành công;
//! 3. phát lại X ⇒ mô phỏng từ chối (nonce đã dùng) ⇒ job chết, không tốn phí;
//! 4. fee-bump: lane 0 trả phí cho tx của lane 1;
//! 5. `index_step` đưa `PaymentSettled` + `MetaTransactionExecuted` (digest khớp) về ExternalPull giả.
mod soroban_common;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use scaas_node::adapter::{index_step, lane_step, recover_lane, ChainAdapter, Expiry, TxStatus};
use scaas_node::adapters::soroban::SorobanAdapter;
use scaas_node::external_pull::Job;
use scaas_node::signer::LocalSigner;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use soroban_common::*;
use stellar_xdr::{
    ContractDataDurability, Int128Parts, InvokeContractArgs, LedgerKey, LedgerKeyContractData,
    Limits, ScNonceKey, ScSymbol, ScVal, SorobanAuthorizedFunction, SorobanAuthorizedInvocation,
    WriteXdr,
};

/// Đúng phép dựng của ExternalPull `fam_soroban.build_terms` (vector chéo ghim ở ba phía).
struct Signed {
    job: Value,
    digest: String,
}

/// The host's nonce entry of (`subject`, `nonce`) at the RPC's newest ledger: that ledger, and the entry's last one.
async fn nonce_entry(subject: &LocalSigner, nonce: i64) -> (u64, Option<u64>) {
    let key = LedgerKey::ContractData(LedgerKeyContractData {
        contract: g(subject).parse().unwrap(),
        key: ScVal::LedgerKeyNonce(ScNonceKey { nonce }),
        durability: ContractDataDurability::Temporary,
    });
    let key = key.to_xdr_base64(Limits::none()).unwrap();
    let r = rpc("getLedgerEntries", json!({"keys": [key]})).await;
    let last = r["entries"][0]["liveUntilLedgerSeq"].as_u64();
    (r["latestLedger"].as_u64().unwrap(), last)
}

/// submit-lanes.md#expiry-retention: the host keeps a spent nonce's entry to the auth entry's `signatureExpirationLedger`, and not
/// after it. So "absent" up to that ledger says "not spent", and later says nothing.
#[tokio::test]
#[ignore]
async fn soroban_nonce_entry_is_kept_to_its_expiration_ledger() {
    let (lane, deployer, payee, subject) = (key(0), key(7), key(8), key(9));
    for k in [&lane, &deployer, &subject] {
        fund(&g(k)).await;
    }
    let token = deploy_token(&secret(7), &g(&deployer), None);
    let (id, admin, to) = (token.as_str(), secret(7), g(&subject));
    cli(&[
        "contract",
        "invoke",
        "--id",
        id,
        "--source-account",
        &admin,
        "--",
        "mint",
        "--to",
        &to,
        "--amount",
        "1000000",
    ]);
    let state = Arc::new(Mutex::new(FakeExternalPull {
        tokens: vec![token.clone()],
        ..Default::default()
    }));
    let external_pull = external_pull_at(start_fake(state.clone()).await);
    let adapter = SorobanAdapter::new(&chain_cfg(false), &[key(0)]).unwrap();
    recover_lane(&adapter, &external_pull, 0, "n#0")
        .await
        .unwrap();
    let nonce = now() as i64;
    let exp = latest_ledger().await + 40;
    let mut pay_ref = [0xE1; 32];
    pay_ref[..8].copy_from_slice(&nonce.to_be_bytes());
    let x = sign_pay(
        &subject,
        &token,
        &g(&payee),
        10,
        pay_ref,
        nonce,
        exp as u32,
        1,
    );
    let job: Job = serde_json::from_value(x.job.clone()).unwrap();
    let before = adapter.expiry(&job, 0).await.unwrap();
    assert!(matches!(before, Expiry::Unspent(_, false)), "{before:?}");
    state.lock().unwrap().jobs.push(x.job);
    assert!(lane_step(&adapter, &external_pull, 0, "n#0").await.unwrap());
    assert_eq!(last_state(&state.lock().unwrap(), 1), "mined");
    let (mut seen, mut at) = (0, 0);
    while at < exp + 3 {
        let (ledger, last) = nonce_entry(&subject, nonce).await;
        if ledger != at {
            println!("GATE ledger {ledger}: the nonce entry's last ledger {last:?}, signed {exp}");
            assert_eq!(last, (ledger <= exp).then_some(exp), "at ledger {ledger}");
            seen += u32::from(ledger <= exp);
            at = ledger;
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
    }
    assert!(seen > 0, "read before its last ledger");
    // the payment's ref still answers
    assert_eq!(adapter.expiry(&job, 0).await.unwrap(), Expiry::Spent);
}

#[allow(clippy::too_many_arguments)]
fn sign_pay(
    subject: &LocalSigner,
    token: &str,
    to: &str,
    amount: i128,
    pay_ref: [u8; 32],
    nonce: i64,
    exp: u32,
    id: i64,
) -> Signed {
    let from = g(subject);
    let valid_until = now() + 600;
    let args = vec![
        addr(&from),
        addr(to),
        ScVal::I128(Int128Parts {
            hi: (amount >> 64) as i64,
            lo: amount as u64,
        }),
        ScVal::Bytes(pay_ref.to_vec().try_into().unwrap()),
        ScVal::U64(valid_until),
    ];
    let call = InvokeContractArgs {
        contract_address: token.parse().unwrap(),
        function_name: ScSymbol("pay".try_into().unwrap()),
        args: args.clone().try_into().unwrap(),
    };
    let root = SorobanAuthorizedInvocation {
        function: SorobanAuthorizedFunction::ContractFn(call),
        sub_invocations: Default::default(),
    };
    let (payload, sig) = signed_auth(subject, nonce, exp, &root);
    let dv = ScVal::Vec(Some(
        vec![
            ScVal::Symbol(ScSymbol("scaas_metaop_v1".try_into().unwrap())),
            ScVal::Bytes(network().to_vec().try_into().unwrap()),
            addr(token),
            ScVal::Symbol(ScSymbol("pay".try_into().unwrap())),
            ScVal::Vec(Some(args.try_into().unwrap())),
        ]
        .try_into()
        .unwrap(),
    ));
    let digest = format!(
        "0x{}",
        alloy::hex::encode(Sha256::digest(dv.to_xdr(Limits::none()).unwrap()))
    );
    let job = json!({"id": id, "kind": "signed_op", "op": {
        "family": "soroban", "contract": token, "from": from, "op_kind": "pay",
        "payload": payload, "signature": sig, "public_key": from,
        "auth_kind": "seed", "digest": digest, "valid_until": valid_until, "extra": {}}});
    Signed { job, digest }
}

#[tokio::test]
#[ignore]
async fn soroban_payments_anti_lock_fee_bump_and_finality() {
    let (lane0, lane1, deployer, payee, subject) = (key(0), key(1), key(7), key(8), key(9));
    for k in [&lane0, &lane1, &deployer, &subject] {
        fund(&g(k)).await;
    }
    let (t1, t2) = (
        deploy_token(&secret(7), &g(&deployer), None),
        deploy_token(&secret(7), &g(&deployer), None),
    );
    for t in [&t1, &t2] {
        cli(&[
            "contract",
            "invoke",
            "--id",
            t,
            "--source-account",
            &secret(7),
            "--",
            "mint",
            "--to",
            &g(&subject),
            "--amount",
            "1000000",
        ]);
    }

    let state = Arc::new(Mutex::new(FakeExternalPull {
        tokens: vec![t1.clone(), t2.clone()],
        ..Default::default()
    }));
    let start = latest_ledger().await;
    state.lock().unwrap().indexed_block = start - 1;
    let external_pull = external_pull_at(start_fake(state.clone()).await);
    let signers = [key(0), key(1)];
    let adapter = SorobanAdapter::new(&chain_cfg(false), &signers).unwrap();
    assert_eq!(adapter.lanes()[1].address, g(&lane1));
    // a `signed_op` runs on the chain's registered tokens, the client's list (`refresh_tokens`), none in the config
    recover_lane(&adapter, &external_pull, 0, "n#0")
        .await
        .unwrap();
    let seq0 = adapter.sequence(0).await.unwrap();

    let exp = start as u32 + 1000;
    let x = sign_pay(
        &subject,
        &t1,
        &g(&payee),
        1_000,
        [0xA1; 32],
        0x1111_2222,
        exp,
        1,
    );
    let y = sign_pay(
        &subject,
        &t2,
        &g(&payee),
        2_000,
        [0xB2; 32],
        -0x3333_4444,
        exp,
        2,
    );

    // Anti-lock (R62): X is withheld; Y on the other contract goes through lane 1.
    state.lock().unwrap().jobs.push(y.job.clone());
    assert!(lane_step(&adapter, &external_pull, 1, "n#1").await.unwrap());
    assert_eq!(
        last_state(&state.lock().unwrap(), 2),
        "mined",
        "{:?}",
        state.lock().unwrap().reports
    );
    // Then X lands, on lane 0.
    state.lock().unwrap().jobs.push(x.job.clone());
    assert!(lane_step(&adapter, &external_pull, 0, "n#0").await.unwrap());
    assert_eq!(
        last_state(&state.lock().unwrap(), 1),
        "mined",
        "{:?}",
        state.lock().unwrap().reports
    );
    assert_eq!(
        report_of(&state.lock().unwrap(), 1, "signed")["signer_address"],
        json!(g(&lane0))
    );
    assert_eq!(
        adapter.sequence(0).await.unwrap(),
        seq0 + 1,
        "the lane's own sequence advanced; the subject sent nothing"
    );

    // Replaying X: the host refuses the spent (address, nonce) at simulation; the nonce read says `consumed` (NET-SOR-0012), no fee spent.
    let mut replay = x.job.clone();
    replay["id"] = json!(3);
    state.lock().unwrap().jobs.push(replay);
    assert!(lane_step(&adapter, &external_pull, 0, "n#0").await.unwrap());
    assert_eq!(last_state(&state.lock().unwrap(), 3), "consumed");
    assert_eq!(adapter.sequence(0).await.unwrap(), seq0 + 1);

    // Fee-bump: lane 0 pays for lane 1's tx.
    let bumped = SorobanAdapter::new(&chain_cfg(true), &signers).unwrap();
    recover_lane(&bumped, &external_pull, 1, "n#1")
        .await
        .unwrap();
    let z = sign_pay(&subject, &t1, &g(&payee), 3_000, [0xC3; 32], 77, exp, 4);
    state.lock().unwrap().jobs.push(z.job.clone());
    assert!(lane_step(&bumped, &external_pull, 1, "n#1").await.unwrap());
    assert_eq!(
        last_state(&state.lock().unwrap(), 4),
        "mined",
        "{:?}",
        state.lock().unwrap().reports
    );

    // Finality: index up to the head; the indexed events carry the digests the subject signed for.
    let mined = latest_ledger().await;
    for _ in 0..60 {
        let _ = index_step(&adapter, &external_pull).await.unwrap();
        if state.lock().unwrap().indexed_block >= mined {
            break;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    let o = state.lock().unwrap();
    assert!(o.indexed_block >= mined);
    assert!(o.refused.is_empty(), "{:?}", o.refused);
    let paid: Vec<_> = o
        .ingested
        .iter()
        .filter(|e| e["event"] == "PaymentSettled")
        .collect();
    let executed: Vec<_> = o
        .ingested
        .iter()
        .filter(|e| e["event"] == "MetaTransactionExecuted")
        .collect();
    assert_eq!(paid.len(), 3, "{:?}", o.ingested);
    let refs: Vec<_> = paid
        .iter()
        .map(|e| e["entry_ref"].as_str().unwrap().to_string())
        .collect();
    for r in ["a1", "b2", "c3"] {
        assert!(refs.contains(&format!("0x{}", r.repeat(32))), "{refs:?}");
    }
    let digests: Vec<_> = executed
        .iter()
        .map(|e| e["digest"].as_str().unwrap().to_string())
        .collect();
    for d in [&x.digest, &y.digest, &z.digest] {
        assert!(digests.contains(d), "{digests:?}");
    }
    for e in o.ingested.iter() {
        assert_eq!(e["from"], json!(g(&subject)));
        assert!(
            e["block_hash"].as_str().unwrap().len() == 66
                && e["tx_hash"].as_str().unwrap().starts_with("0x")
        );
    }
    let y_tx = report_of(&o, 2, "signed")["tx_hash"].clone();
    assert!(paid
        .iter()
        .any(|e| e["tx_hash"] == y_tx && e["amount"] == "2000" && e["contract"] == json!(t2)));
}

/// NODE-LANE-0026, Protocol 30: one signed operation in the transactions of two lanes. One runs; the other fails in a ledger, and has
/// used its lane's sequence as well.
#[tokio::test]
#[ignore]
async fn a_failed_soroban_call_uses_its_sequence() {
    let lanes = [key(20), key(21)];
    let (deployer, payee, subject) = (key(27), key(28), key(29));
    for k in lanes.iter().chain([&deployer, &subject]) {
        fund(&g(k)).await;
    }
    let token = deploy_token(&secret(27), &g(&deployer), None);
    cli(&[
        "contract",
        "invoke",
        "--id",
        &token,
        "--source-account",
        &secret(27),
        "--",
        "mint",
        "--to",
        &g(&subject),
        "--amount",
        "1000000",
    ]);
    let state = Arc::new(Mutex::new(FakeExternalPull {
        tokens: vec![token.clone()],
        ..Default::default()
    }));
    let external_pull = external_pull_at(start_fake(state.clone()).await);
    let adapter = SorobanAdapter::new(&chain_cfg(false), &lanes).unwrap();
    recover_lane(&adapter, &external_pull, 0, "n#0")
        .await
        .unwrap();
    let nonce = now() as i64;
    let exp = latest_ledger().await as u32 + 200;
    let x = sign_pay(&subject, &token, &g(&payee), 10, [0xF1; 32], nonce, exp, 1);
    let job: Job = serde_json::from_value(x.job).unwrap();
    let mut out = vec![];
    for lane in 0..2 {
        let built = adapter.build(&job, lane).await.unwrap();
        let before = adapter.sequence(lane).await.unwrap();
        out.push((before, adapter.sign(built, lane, before).await.unwrap()));
    }
    for (_, s) in &out {
        adapter.submit(s).await.unwrap();
    }
    let mut failed = 0;
    for (lane, (before, s)) in out.iter().enumerate() {
        let mut status = TxStatus::Unknown;
        for _ in 0..60 {
            status = adapter.tx_status(&s.tx_id).await.unwrap();
            if !matches!(status, TxStatus::Unknown | TxStatus::Pending) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
        let after = adapter.sequence(lane).await.unwrap();
        println!("GATE lane {lane}: sequence {before} -> {after}, {status:?}");
        assert_eq!(after, before + 1, "{status:?}");
        if let TxStatus::Reverted { height, .. } = status {
            failed += 1;
            let mark = adapter.op_consumed_from(&job, height.unwrap()).await;
            assert_eq!(mark.unwrap(), Some(true));
        }
    }
    assert_eq!(failed, 1, "one ran, one failed");
}
