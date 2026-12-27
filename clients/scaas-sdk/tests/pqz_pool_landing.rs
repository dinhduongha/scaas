// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! PQZ anonymity L4 Task 36: the pool's operations landing on a local Nethermind copy, ignored by default and run by
//! `clients/scaas-sdk/runs/2026-12-09-pqz-pool-l4-landing.sh`, which deploys, makes the tokens and names all of it in the JSON
//! file `SCAAS_POOL_LANDING`. Every transaction is sent by the wallet's own native key: no gateway runs here. UNAUDITED.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[path = "common/anvil.rs"]
mod anvil_chain;
use anvil_chain::{cast, chain_uid_at, REPO};
use scaas_sdk::account::{PaymentKemAttrs, Register, RegisterAttrs};
use scaas_sdk::confidential::{
    PqzAnonAmount, PqzAnonAuditLink, PqzAnonAuditRequest, PqzAnonCarrier, PqzAnonDepositHidden,
    PqzAnonDepositPublic, PqzAnonNote, PqzAnonNoteState, PqzAnonOwed, PqzAnonOwedBy, PqzAnonPayout,
    PqzAnonRagequit, PqzAnonScanRequest, PqzAnonWithdraw,
};
use scaas_sdk::op::{KeyRef, OpState, Prepared, SubmitPath};
use scaas_sdk::vault::{ImportWords, MemoryStore};
use scaas_sdk::wallet::Envelope;
use scaas_sdk::{
    ChainProfile, EndpointConfig, Family, Finality, GasRows, Limits, RuntimeChoice, Sdk, SdkConfig,
    SdkError,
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
    /// the kind of its UA's key
    kind: u16,
    ua: String,
}

impl Copy {
    async fn new(account: u32) -> Copy {
        Self::of(FNDSA512, account).await
    }
    async fn of(kind: u16, account: u32) -> Copy {
        let at = std::env::var("SCAAS_POOL_LANDING").expect("the runner's SCAAS_POOL_LANDING");
        let at: Value = serde_json::from_str(&std::fs::read_to_string(at).unwrap()).unwrap();
        let of = |k: &str| at[k].as_str().unwrap().to_ascii_lowercase();
        let rpc = at["rpc"].as_str().unwrap();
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
            tx_gas_cap: Some(CAP),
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
            ua: String::new(),
        };
        c.ua = c.register(account).await;
        c
    }
    fn payer(&self) -> KeyRef {
        KeyRef::Native {
            seed: self.seed.clone(),
            network: "evm".into(),
            index: 0,
        }
    }
    fn key(&self, account: u32) -> KeyRef {
        KeyRef::Ua {
            seed: self.seed.clone(),
            kind: self.kind,
            account,
            index: 0,
        }
    }
    async fn register(&self, account: u32) -> String {
        let acc = self.sdk.account();
        let review = acc.review_register(Register {
            key: self.key(account),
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
        let writes = acc.prepare_register(review.await.unwrap()).await.unwrap();
        let ua = writes[0].ua();
        for w in writes {
            // `None`: an earlier test of this run registered it
            let Some(q) = acc.quote_registry_write(w.clone()).await.unwrap() else {
                continue;
            };
            let op = acc.submit_registry_write(w, q).await.unwrap();
            self.landed(&op).await;
        }
        ua
    }
    async fn landed(&self, op: &str) {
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
        assert!(matches!(last, Some(OpState::Landed { .. })), "{last:?}");
    }
    /// `p` sent by the native key: every quote within the chain's cap, its use within the quote.
    async fn lands(&self, entry: &str, p: Arc<Prepared>) {
        assert_eq!(p.entry(), entry);
        let path = SubmitPath::SelfRelay {
            payer: self.payer(),
        };
        let q = self.sdk.op().quote(p.clone(), path).await.unwrap();
        println!(
            "landing {entry} gas_limit {} regular_gas {}",
            q.gas_limit, q.regular_gas
        );
        assert!(q.regular_gas <= CAP, "{entry}");
        let op = self.sdk.op().submit(p, q).await.unwrap();
        self.landed(&op).await;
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
    async fn deposits(&self, account: u32, token: &str) {
        self.give(token, self.number("denomination") * self.number("scale"));
        let p = PqzAnonDepositPublic {
            seed: self.seed.clone(),
            key: self.key(account),
            chain: "copy".into(),
            token: token.into(),
            denomination: self.number("denomination").to_string(),
            payee: None,
            confirmed: None,
            batch: None,
            valid_until_block: self.block() + 200,
        };
        let p = self.sdk.confidential().pqz_anon_deposit_public(p).await;
        self.lands("mtxPoolDepositPublic", p.unwrap()).await;
    }
    async fn exit(
        &self,
        account: u32,
        token: &str,
        n: &PqzAnonNote,
        hidden: bool,
    ) -> Result<Arc<Prepared>, SdkError> {
        let PqzAnonAmount::Value { amount } = &n.live_value else {
            panic!("a note of known value")
        };
        let r = PqzAnonRagequit {
            scan: self.scan_of(token),
            key: self.key(account),
            note: n.id,
            value: amount.clone(),
            hidden,
            valid_blocks: 200,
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

fn spendable(n: &PqzAnonNote) -> bool {
    n.state == PqzAnonNoteState::Spendable
}
fn is(a: &PqzAnonAmount, v: u64) -> bool {
    *a == PqzAnonAmount::Value {
        amount: v.to_string(),
    }
}

/// A public deposit, a public withdraw of a part of it, the same notes to a wallet of the same words with no state, and a ragequit
/// of the change: each by its record, each within the cap.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs a local Nethermind copy (clients/scaas-sdk/runs/2026-12-09-pqz-pool-l4-landing.sh)"]
async fn deposit_withdraw_and_ragequit_land() {
    let c = Copy::new(31).await;
    let (t, conf) = (c.token("plain"), c.sdk.confidential());
    let (v, scale) = (c.number("denomination"), c.number("scale"));
    c.deposits(31, &t).await;
    let n = c.notes(&t, 1, spendable).await.remove(0);
    assert!(is(&n.live_value, v), "{n:?}");

    let to = format!("0x{}", "77".repeat(32));
    let w = conf.pqz_anon_withdraw(c.withdraw(&t, &n, &to, v / 4, false));
    c.lands("mtxPoolWithdraw", w.await.unwrap()).await;
    assert_eq!(c.units(&t, &to), v / 4 * scale);
    let left = |n: &PqzAnonNote| spendable(n) && !n.spends.is_empty();
    let n = c.notes(&t, 1, left).await.remove(0);
    assert!(is(&n.live_value, v - v / 4), "{n:?}");
    let fresh = Copy::new(31).await;
    assert_eq!(fresh.notes(&t, 1, left).await, std::slice::from_ref(&n));

    let before = c.units(&t, &c.ua);
    let r = c.exit(31, &t, &n, false).await.unwrap();
    c.lands("mtxPoolRagequit", r).await;
    assert_eq!(c.units(&t, &c.ua), before + (v - v / 4) * scale);
}

/// A withdraw on a token with the auditor link, then its link: owed by the scan, landed by its record, owed no more. The wallet is
/// not the auditor: its audit names the link as not its key's.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs a local Nethermind copy (clients/scaas-sdk/runs/2026-12-09-pqz-pool-l4-landing.sh)"]
async fn a_linked_withdraw_and_its_link_land() {
    let c = Copy::new(32).await;
    let (t, conf) = (c.token("linked"), c.sdk.confidential());
    let from_block = c.block();
    c.deposits(32, &t).await;
    let n = c.notes(&t, 1, spendable).await.remove(0);
    let to = format!("0x{}", "78".repeat(32));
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
        signer: c.key(32),
        chain: "copy".into(),
        token: t.clone(),
        from_block,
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
    let c = Copy::new(33).await;
    let before = c.sent();
    let door = c.sdk.confidential();
    let r = door.pqz_anon_deposit_hidden(PqzAnonDepositHidden {
        seed: c.seed.clone(),
        key: c.key(33),
        key_version: 0,
        chain: "copy".into(),
        token: c.token("plain"),
        amount: "1000".into(),
        payee: None,
        confirmed: None,
        batch: None,
        valid_until_block: c.block() + 200,
        envelope: Envelope {
            valid_until: 0,
            mode: 0,
            relayer: None,
            fee: "0".into(),
            fee_recipient: None,
        },
        payer: Some(c.payer()),
        submitter: false,
    });
    assert_eq!(r.await.unwrap_err().code(), "SubmitPathNone");
    assert_eq!(c.sent(), before);
}

/// Step 4b: a ragequit as a credit lands for a key it fits. For one it does not (L2 Task 30's record: the cached `mldsa65`, every
/// hidden shape) it is refused by name before anything is sent, the note still live, and the public one of the same note lands.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs a local Nethermind copy (clients/scaas-sdk/runs/2026-12-09-pqz-pool-l4-landing.sh)"]
async fn unfit_exit_refused_before_any_send_then_public_lands() {
    let c = Copy::new(34).await;
    let t = c.token("plain");
    c.deposits(34, &t).await;
    let n = c.notes(&t, 1, spendable).await.remove(0);
    let r = c.exit(34, &t, &n, true).await.unwrap();
    c.lands("mtxPoolRagequit", r).await;
    c.notes(&t, 0, spendable).await;

    let c = Copy::of(MLDSA65, 34).await;
    c.deposits(34, &t).await;
    let n = c.notes(&t, 1, spendable).await.remove(0);
    let before = c.sent();
    let r = c.exit(34, &t, &n, true).await;
    assert_eq!(r.unwrap_err().code(), "AnonExitUnfit");
    assert_eq!(c.sent(), before);
    let still = c.notes(&t, 1, spendable).await;
    assert_eq!(still, std::slice::from_ref(&n));
    let (units, v) = (c.units(&t, &c.ua), c.number("denomination"));
    let r = c.exit(34, &t, &n, false).await.unwrap();
    c.lands("mtxPoolRagequit", r).await;
    assert_eq!(c.units(&t, &c.ua), units + v * c.number("scale"));
}
