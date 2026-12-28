// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! PQZ anonymity L4 Task 36: the pool's operations landing on a local Nethermind copy, ignored by default and run by
//! `clients/scaas-sdk/runs/2026-12-09-pqz-pool-l4-landing.sh`, which deploys, makes the tokens and names all of it in the JSON
//! file `SCAAS_POOL_LANDING`. Every transaction is sent by the wallet's own native key: no gateway runs here. A quote adds a
//! transaction's execution and its calldata's floor and half of both, so with a proof in it it is above the per-transaction cap
//! (plan Task 36, Step 4): what lands does so on a chain profile that names no cap, and the cap has cases of its own. UNAUDITED.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[path = "common/anvil.rs"]
mod anvil_chain;
use anvil_chain::{cast, chain_uid_at, REPO};
use scaas_sdk::account::{PaymentKemAttrs, Register, RegisterAttrs};
use scaas_sdk::confidential::{
    PqzAccountOp, PqzAnonAmount, PqzAnonAuditLink, PqzAnonAuditRequest, PqzAnonCarrier,
    PqzAnonDepositHidden, PqzAnonDepositPublic, PqzAnonNote, PqzAnonNoteId, PqzAnonNoteState,
    PqzAnonOwed, PqzAnonOwedBy, PqzAnonOwnSteps, PqzAnonPayout, PqzAnonRagequit,
    PqzAnonScanRequest, PqzAnonStepTwo, PqzAnonWithdraw, PqzShield,
};
use scaas_sdk::op::{ConfirmPayerLink, KeyRef, OpState, Prepared, SubmitPath};
use scaas_sdk::vault::{ImportWords, MemoryStore};
use scaas_sdk::wallet::Envelope;
use scaas_sdk::{
    ChainProfile, EndpointConfig, Family, Finality, GasBase, GasLine, GasRows, GasVerify, Limits,
    RuntimeChoice, Sdk, SdkConfig, SdkError,
};
use scaas_ua::wallet::{Network, SecretBytes, Wallet};
use serde_json::Value;
use std::sync::Arc;
use std::time::Duration;
use zeroize::Zeroizing;

const MLDSA65: u16 = 0x0131;
const FNDSA512: u16 = 0x0132;
const CAP: u64 = 1 << 24;

fn sec(s: &str) -> Arc<SecretBytes> {
    Arc::new(SecretBytes::from_zeroizing(Zeroizing::new(s.as_bytes().to_vec())).unwrap())
}

/// The wallet over the copy: the repository's seed, its native key 0 the payer, a UA of its own the depositor.
struct Copy {
    sdk: Arc<Sdk>,
    seed: String,
    at: Value,
    holder: String,
    /// the kind and the account of its UA's key
    kind: u16,
    account: u32,
    ua: String,
}

/// The chain's own rows, as the runner measured them on this copy: the reference table has none for these variants, nor for an
/// `mldsa65` signature checked in software.
fn rows(at: &Value) -> GasRows {
    let row = |r: &Value| GasBase {
        entry: r["entry"].as_str().unwrap().into(),
        kind: "pqz".into(),
        variant: Some(r["variant"].as_str().unwrap().into()),
        fresh: true,
        gas: r["gas"].as_u64().unwrap(),
        per_byte: None,
        save: None,
        fee_extra: None,
        ua_extra: None,
        per_item: None,
        per_item_also: None,
        regular: Some(r["regular"].as_u64().unwrap()),
    };
    let check = |r: &Value| GasVerify {
        signer: u16::try_from(r["signer"].as_u64().unwrap()).unwrap(),
        gas: r["gas"].as_u64().unwrap(),
        sig_bytes: r["sigBytes"].as_u64().unwrap(),
        margin: 0,
        per_item: None,
        line: GasLine::default(),
    };
    GasRows {
        base: at["gas"].as_array().unwrap().iter().map(row).collect(),
        verify: at["verify"]
            .as_array()
            .into_iter()
            .flatten()
            .map(check)
            .collect(),
    }
}

impl Copy {
    /// The wallet of the `kind` key `account`, its chain profile without a per-transaction cap.
    async fn new(kind: u16, account: u32) -> Copy {
        Self::of(kind, account, None).await
    }
    async fn of(kind: u16, account: u32, tx_gas_cap: Option<u64>) -> Copy {
        let at = std::env::var("SCAAS_POOL_LANDING").expect("the runner's SCAAS_POOL_LANDING");
        let at: Value = serde_json::from_str(&std::fs::read_to_string(at).unwrap()).unwrap();
        let of = |k: &str| at[k].as_str().unwrap().to_ascii_lowercase();
        let rpc = at["rpc"].as_str().unwrap();
        // the runner's pass over the same copy has keys of its own
        let account = account + u32::try_from(at["accounts"].as_u64().unwrap()).unwrap();
        let p = ChainProfile {
            key: "copy".into(),
            family: Family::Evm,
            chain_id: at["chainId"].as_u64(),
            chain_uid: chain_uid_at(rpc),
            rpc: vec![EndpointConfig {
                url: rpc.into(),
                class: scaas_rpc::Class::Named,
                label: None,
                auth: None,
            }],
            rpc_policy: scaas_rpc::Policy::Failover,
            gateways: vec![],
            registry: Some(of("registry")),
            factory: Some(of("factory")),
            router: None,
            finality: Finality::Depth(1),
            tx_gas_cap,
            tokens: vec![],
            gas: rows(&at),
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
        let sdk = Sdk::open(SdkConfig {
            chain_profiles: vec![p],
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
        let words = ImportWords {
            label: "main".into(),
            words: sec(REPO),
            vault_passphrase: sec("river-otter-7 ünï"),
        };
        let seed = sdk.vault().import_words(words).await.unwrap().id;
        let holder = Wallet::from_mnemonic(REPO, "").unwrap();
        let holder = holder.native_key(Network::Evm, 0, None).unwrap();
        let mut c = Copy {
            sdk,
            seed,
            at,
            holder: holder.address().unwrap().to_ascii_lowercase(),
            kind,
            account,
            ua: String::new(),
        };
        c.ua = c.register().await;
        c
    }
    fn payer(&self) -> KeyRef {
        KeyRef::Native {
            seed: self.seed.clone(),
            network: "evm".into(),
            index: 0,
        }
    }
    fn key(&self) -> KeyRef {
        KeyRef::Ua {
            seed: self.seed.clone(),
            kind: self.kind,
            account: self.account,
            index: 0,
        }
    }
    async fn register(&self) -> String {
        let acc = self.sdk.account();
        let review = acc.review_register(Register {
            key: self.key(),
            chain: "copy".into(),
            attrs: RegisterAttrs {
                pqz_key: true,
                kem: false,
                payment_kem: PaymentKemAttrs {
                    zether_pool: false,
                    pqz_pool: true,
                },
            },
            payer: self.payer(),
        });
        let review = review.await.unwrap();
        let ua = review.ua();
        // no write, or one without a quote: an earlier wallet of this run registered it
        for w in acc.prepare_register(review).await.unwrap() {
            let Some(q) = acc.quote_registry_write(w.clone()).await.unwrap() else {
                continue;
            };
            let op = acc.submit_registry_write(w, q).await.unwrap();
            self.landed(&op).await;
        }
        ua
    }
    /// The block `op` landed in.
    async fn landed(&self, op: &str) -> u64 {
        let mut last = None;
        for _ in 0..240 {
            let s = self.sdk.op().state(op.to_owned()).await.unwrap();
            let done = s.is_terminal();
            last = Some(s);
            if done {
                break;
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
        let Some(OpState::Landed { block, .. }) = last else {
            let why = self.sdk.op().refusal(op.to_owned()).await;
            panic!("{last:?}, refused for {why:?}")
        };
        block
    }
    /// The confirmation of the native key as the own account.
    fn link(&self) -> ConfirmPayerLink {
        ConfirmPayerLink {
            payer: self.holder.clone(),
        }
    }
    /// `p` sent by the native key, the gas of its receipt within the quote's. The line is the runner's: it reads the
    /// transaction's own figures by its hash.
    async fn lands(&self, entry: &str, p: Arc<Prepared>) {
        assert_eq!(p.entry(), entry);
        let path = SubmitPath::SelfRelay {
            payer: self.payer(),
        };
        let q = self.sdk.op().quote(p.clone(), path).await.unwrap();
        let (limit, regular) = (q.gas_limit, q.regular_gas);
        let from = q.gas_from.clone().unwrap();
        let ops = self.sdk.op();
        let op = ops.submit_linked(p, q, self.link()).await.unwrap();
        let block = format!("{:#x}", self.landed(&op).await);
        let all = cast(&[
            "rpc",
            "eth_getBlockReceipts",
            &block,
            "--rpc-url",
            self.rpc(),
        ]);
        let mut all: Vec<Value> = serde_json::from_str(&all).unwrap();
        all.retain(|r| r["from"].as_str() == Some(&self.holder));
        assert_eq!(
            all.len(),
            1,
            "{entry}: the payer's transactions in its block"
        );
        let tx = all[0]["transactionHash"].as_str().unwrap();
        let used = all[0]["gasUsed"].as_str().unwrap();
        let used = u64::from_str_radix(used.trim_start_matches("0x"), 16).unwrap();
        let line = serde_json::json!({
            "entry": entry, "signer": self.kind, "tx": tx, "quote": limit, "quoteRegular": regular, "row": format!("{:?}", from.base),
        });
        println!("landing {line}");
        assert!(used <= limit, "{entry}: {used} used, {limit} quoted");
    }
    fn token(&self, name: &str) -> String {
        self.at["tokens"][name]
            .as_str()
            .unwrap()
            .to_ascii_lowercase()
    }
    fn number(&self, k: &str) -> u64 {
        self.at[k].as_u64().unwrap()
    }
    fn rpc(&self) -> &str {
        self.at["rpc"].as_str().unwrap()
    }
    fn block(&self) -> u64 {
        cast(&["block-number", "--rpc-url", self.rpc()])
            .parse()
            .unwrap()
    }
    fn sent(&self) -> String {
        cast(&["nonce", &self.holder, "--rpc-url", self.rpc()])
    }
    /// The public units of the UA `ua`.
    fn units(&self, token: &str, ua: &str) -> u64 {
        let call = ["call", token, "balanceOfUA(bytes32)(uint256)", ua];
        let b = cast(&[&call[..], &["--rpc-url", self.rpc()]].concat());
        b.split_whitespace().next().unwrap().parse().unwrap()
    }
    /// `units` of the payer's public units to the wallet's UA.
    fn give(&self, token: &str, units: u64) {
        let key = cast(&["wallet", "private-key", "--mnemonic", REPO]);
        let call = ["send", token, "transferToUA(bytes32,uint256)", &self.ua];
        let n = units.to_string();
        let by = [&n[..], "--private-key", &key, "--rpc-url", self.rpc()];
        cast(&[&call[..], &by].concat());
    }
    fn scan_of(&self, token: &str) -> PqzAnonScanRequest {
        PqzAnonScanRequest {
            seed: self.seed.clone(),
            ua: self.ua.clone(),
            chain: "copy".into(),
            token: token.into(),
            signer: None,
            asp: None,
        }
    }
    /// The notes once a scan holds `n` of them that `f` takes.
    async fn notes(&self, token: &str, n: usize, f: fn(&PqzAnonNote) -> bool) -> Vec<PqzAnonNote> {
        for _ in 0..60 {
            let c = self.sdk.confidential();
            let mut all = c.pqz_anon_scan(self.scan_of(token)).await.unwrap().notes;
            all.retain(f);
            if all.len() == n {
                return all;
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        panic!("the scan never held {n} such notes")
    }
    async fn deposits(&self, token: &str) {
        self.give(token, self.number("denomination") * self.number("scale"));
        let p = PqzAnonDepositPublic {
            seed: self.seed.clone(),
            key: self.key(),
            chain: "copy".into(),
            token: token.into(),
            denomination: self.number("denomination").to_string(),
            payee: None,
            confirmed: None,
            batch: None,
            valid_until_block: self.block() + 200,
            group: None,
            attestation: None,
        };
        let p = self.sdk.confidential().pqz_anon_deposit_public(p).await;
        self.lands("mtxPoolDepositPublic", p.unwrap()).await;
    }
    /// A hidden deposit of `amount`, the native payer the one path of its step 2.
    fn hidden(&self, token: &str, amount: u64) -> PqzAnonDepositHidden {
        PqzAnonDepositHidden {
            seed: self.seed.clone(),
            key: self.key(),
            key_version: 0,
            chain: "copy".into(),
            token: token.into(),
            amount: amount.to_string(),
            payee: None,
            confirmed: None,
            batch: None,
            valid_until_block: self.block() + 200,
            envelope: envelope(),
            payer: Some(self.payer()),
            own_steps: Some(PqzAnonOwnSteps::Both),
            own_link: Some(self.link()),
            submitter: false,
            group: None,
            attestation: None,
        }
    }
    async fn exit(
        &self,
        token: &str,
        n: &PqzAnonNote,
        hidden: bool,
    ) -> Result<Arc<Prepared>, SdkError> {
        let r = PqzAnonRagequit {
            scan: self.scan_of(token),
            key: self.key(),
            note: n.id,
            hidden,
            valid_blocks: 200,
            own_account: Some(self.holder.clone()),
            own_link: Some(self.link()),
        };
        self.sdk.confidential().pqz_anon_ragequit(r).await
    }
    fn withdraw(
        &self,
        token: &str,
        n: &PqzAnonNote,
        to: &str,
        w: u64,
        link: bool,
    ) -> PqzAnonWithdraw {
        PqzAnonWithdraw {
            scan: self.scan_of(token),
            note: n.id,
            position: n.position.unwrap(),
            payout: PqzAnonPayout::Public {
                recipient: to.into(),
            },
            amount: w.to_string(),
            by: PqzAnonCarrier::Own {
                account: self.holder.clone(),
                linked: true,
                fee_b: None,
                fee_l: link.then(|| "0".into()),
            },
            payee: None,
            confirmed: None,
            change: None,
            valid_blocks: 200,
        }
    }
}

/// The account word of an address: a withdraw to a UA needs that UA registered (`UANotRegistered`).
fn address(byte: &str) -> String {
    format!("0x{}{}", "00".repeat(12), byte.repeat(20))
}
fn envelope() -> Envelope {
    let now = std::time::SystemTime::UNIX_EPOCH
        .elapsed()
        .unwrap()
        .as_secs();
    Envelope {
        valid_until: now + 900,
        mode: 0,
        relayer: None,
        fee: "0".into(),
        fee_recipient: None,
    }
}
fn spendable(n: &PqzAnonNote) -> bool {
    n.state == PqzAnonNoteState::Spendable
}
fn is(a: &PqzAnonAmount, v: u64) -> bool {
    *a == PqzAnonAmount::Value {
        amount: v.to_string(),
    }
}

/// A public deposit, a public withdraw of a part of it, the same notes to a wallet of the same words with no state, and a ragequit
/// of the change: each by its record, each within its quote.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs a local Nethermind copy (clients/scaas-sdk/runs/2026-12-09-pqz-pool-l4-landing.sh)"]
async fn deposit_withdraw_and_ragequit_land() {
    let c = Copy::new(FNDSA512, 31).await;
    let (t, conf) = (c.token("plain"), c.sdk.confidential());
    let (v, scale) = (c.number("denomination"), c.number("scale"));
    c.deposits(&t).await;
    let n = c.notes(&t, 1, spendable).await.remove(0);
    assert!(is(&n.live_value, v), "{n:?}");

    let to = address("77");
    let before = c.units(&t, &to);
    let w = conf.pqz_anon_withdraw(c.withdraw(&t, &n, &to, v / 4, false));
    c.lands("mtxPoolWithdraw", w.await.unwrap()).await;
    assert_eq!(c.units(&t, &to), before + v / 4 * scale);
    let left = |n: &PqzAnonNote| spendable(n) && !n.spends.is_empty();
    let n = c.notes(&t, 1, left).await.remove(0);
    assert!(is(&n.live_value, v - v / 4), "{n:?}");
    let fresh = Copy::new(FNDSA512, 31).await;
    assert_eq!(fresh.notes(&t, 1, left).await, std::slice::from_ref(&n));

    let before = c.units(&t, &c.ua);
    let r = c.exit(&t, &n, false).await.unwrap();
    c.lands("mtxPoolRagequit", r).await;
    assert_eq!(c.units(&t, &c.ua), before + (v - v / 4) * scale);
}

/// The hidden deposit: units shielded to the wallet's UA, its account prepared, step 1 out of the hidden balance, then step 2 read
/// from the chain and sent by the wallet, the note spendable at the amount and nothing owed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs a local Nethermind copy (clients/scaas-sdk/runs/2026-12-09-pqz-pool-l4-landing.sh)"]
async fn a_hidden_deposit_and_its_step_two_land() {
    let c = Copy::new(FNDSA512, 36).await;
    let (t, conf) = (c.token("plain"), c.sdk.confidential());
    let shield = PqzShield {
        signer: c.payer(),
        chain: "copy".into(),
        token: t.clone(),
        batch: "0".into(),
        to_ua: c.ua.clone(),
        amount: "5000".into(),
        envelope: envelope(),
    };
    let p = conf.prepare_pqz_shield(shield).await.unwrap();
    c.lands("mtxShield", p).await;
    for half in ["0", "1"] {
        let half = PqzAccountOp {
            signer: c.key(),
            chain: "copy".into(),
            token: t.clone(),
            batch: "0".into(),
            ua: c.ua.clone(),
            key_version: 0,
            value: half.into(),
            envelope: envelope(),
        };
        let p = conf.prepare_pqz_prepare_acc(half).await.unwrap();
        c.lands("mtxPrepareAcc", p).await;
    }
    let p = conf.pqz_anon_deposit_hidden(c.hidden(&t, 1_000));
    c.lands("mtxPoolDepositHidden", p.await.unwrap()).await;
    let n = c
        .notes(&t, 1, |n| n.state == PqzAnonNoteState::Pending)
        .await;
    let PqzAnonNoteId::Deposit { deposit_no } = n[0].id else {
        panic!("{:?}", n[0].id)
    };
    let scan = || PqzAnonScanRequest {
        signer: Some(c.key()),
        ..c.scan_of(&t)
    };
    let two = || {
        let (own, link) = (Some(c.holder.clone()), Some(c.link()));
        conf.pqz_anon_deposit_complete(scan(), deposit_no, c.block() + 200, own, link)
    };
    let PqzAnonStepTwo::Ready { prepared } = two().await.unwrap() else {
        panic!("step 2 is owed")
    };
    c.lands("mtxPoolDepositComplete", prepared).await;
    // the amount is read with the UA's key alone
    let n = c.notes(&t, 1, spendable).await.remove(0);
    assert!(n.live_value == PqzAnonAmount::Unknown);
    let mut read = conf.pqz_anon_scan(scan()).await.unwrap().notes;
    read.retain(|x| x.id == n.id && spendable(x));
    assert!(is(&read[0].live_value, 1_000));
    assert!(matches!(two().await.unwrap(), PqzAnonStepTwo::Landed));
}

/// A withdraw on a token with the auditor link, then its link: owed by the scan, landed by its record, owed no more. The wallet is
/// not the auditor: its audit names the link as not its key's.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs a local Nethermind copy (clients/scaas-sdk/runs/2026-12-09-pqz-pool-l4-landing.sh)"]
async fn a_linked_withdraw_and_its_link_land() {
    let c = Copy::new(FNDSA512, 32).await;
    let (t, conf) = (c.token("linked"), c.sdk.confidential());
    let from_block = c.block();
    c.deposits(&t).await;
    let n = c.notes(&t, 1, spendable).await.remove(0);
    let to = address("78");
    let w = conf.pqz_anon_withdraw(c.withdraw(&t, &n, &to, 1_000, true));
    c.lands("mtxPoolWithdraw", w.await.unwrap()).await;
    let owes = |n: &PqzAnonNote| n.spends.iter().any(|s| s.owes.is_some());
    let n = c.notes(&t, 1, owes).await.remove(0);
    let by = || PqzAnonOwedBy::Own {
        fee_recipient: None,
        account: c.holder.clone(),
        linked: true,
    };
    let nf = n.spends[0].nullifier.clone();
    let owed = || conf.pqz_anon_withdraw_owed(c.scan_of(&t), nf.clone(), by(), 200);
    let PqzAnonOwed::Ready { prepared } = owed().await.unwrap() else {
        panic!("the link is owed")
    };
    c.lands("mtxPoolLink", prepared).await;
    c.notes(&t, 1, |n| n.spends.iter().any(|s| s.owes.is_none()))
        .await;
    assert!(matches!(owed().await.unwrap(), PqzAnonOwed::Landed));
    let a = conf.pqz_anon_audit_scan(PqzAnonAuditRequest {
        signer: c.key(),
        chain: "copy".into(),
        token: t.clone(),
        from_block,
        accept_token_key_exposure: false,
    });
    let a = a.await.unwrap();
    assert_eq!(a.spends.len(), 1);
    assert!(a.spends[0].link == PqzAnonAuditLink::NotThisKey);
}

/// PQP-0091's `NOTE-IN` case: on a chain with the per-transaction cap, a step 2 that only the native payer could send has no path,
/// known before step 1: nothing is sent.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs a local Nethermind copy (clients/scaas-sdk/runs/2026-12-09-pqz-pool-l4-landing.sh)"]
async fn capped_step_two_has_no_path() {
    let c = Copy::of(FNDSA512, 33, Some(CAP)).await;
    let before = c.sent();
    let door = c.sdk.confidential();
    let r = door.pqz_anon_deposit_hidden(c.hidden(&c.token("plain"), 1_000));
    assert_eq!(r.await.unwrap_err().code(), "SubmitPathNone");
    assert_eq!(c.sent(), before);
}

/// Step 4b: under the chain's cap a ragequit as a credit is prepared for a key it fits, and it lands. For one it does not (L2
/// Task 30's record: the cached `mldsa65`, every hidden shape, in the `soft` configuration alone) it is refused by name before
/// anything is sent, the note still live. The public one of the same note lands.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs a local Nethermind copy (clients/scaas-sdk/runs/2026-12-09-pqz-pool-l4-landing.sh)"]
async fn unfit_exit_refused_before_any_send_then_public_lands() {
    let c = Copy::new(FNDSA512, 34).await;
    let t = c.token("plain");
    c.deposits(&t).await;
    let n = c.notes(&t, 1, spendable).await.remove(0);
    let capped = Copy::of(FNDSA512, 34, Some(CAP)).await;
    let same = capped.notes(&t, 1, spendable).await;
    assert_eq!(same, std::slice::from_ref(&n));
    capped.exit(&t, &n, true).await.unwrap();
    let r = c.exit(&t, &n, true).await.unwrap();
    c.lands("mtxPoolRagequit", r).await;
    c.notes(&t, 0, spendable).await;

    // another account: the PQZ key of a seed goes by account and index, and the registry takes it for one UA (`UAKeyInUse`)
    let c = Copy::new(MLDSA65, 35).await;
    c.deposits(&t).await;
    let n = c.notes(&t, 1, spendable).await.remove(0);
    let capped = Copy::of(MLDSA65, 35, Some(CAP)).await;
    let same = capped.notes(&t, 1, spendable).await;
    assert_eq!(same, std::slice::from_ref(&n));
    let before = c.sent();
    let r = capped.exit(&t, &n, true).await;
    // the record of the precompile configuration has no unfit kind at this set: there the key's check is the chain's own
    match c.at["config"].as_str() {
        Some("soft") => assert_eq!(r.unwrap_err().code(), "AnonExitUnfit"),
        _ => assert!(r.is_ok(), "{r:?}"),
    }
    assert_eq!(c.sent(), before);
    let still = c.notes(&t, 1, spendable).await;
    assert_eq!(still, std::slice::from_ref(&n));
    let (units, v) = (c.units(&t, &c.ua), c.number("denomination"));
    let r = c.exit(&t, &n, false).await.unwrap();
    c.lands("mtxPoolRagequit", r).await;
    assert_eq!(c.units(&t, &c.ua), units + v * c.number("scale"));
}
