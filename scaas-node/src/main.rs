//! scaas-node --config node.toml            chạy các mô-đun bật trong config
//! scaas-node addresses --config node.toml  in địa chỉ lane dẫn xuất rồi thoát
//! scaas-node store init --config node.toml      tạo store MỚI cho một node mới (node không bao giờ tự tạo store)
//! scaas-node store restored --config node.toml  bắt buộc sau mỗi lần restore store: restore_epoch + 1 (R110)
//! scaas-node keystore new --kind <mnemonic|secp256k1|ed25519> --out <dir> --name <file>
//!     (bí mật đọc từ stdin, passphrase từ $SCAAS_KEYSTORE_PASSPHRASE)
//!
//! Một binary, mô-đun bật bằng config (`_USER-DECISIONS` §23.3). Mỗi chain EVM: một `submit` mỗi lane
//! (R62), một `indexer`, và (tuỳ chọn) gateway HTTP chung. Họ khác và Hedera (R6-1): `lane_runner` mỗi lane + `index_runner`.
use std::collections::HashMap;
use std::io::Read;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use scaas_node::adapter::{index_runner, lane_runner, Unsettled, UNSETTLED_MAX};
use scaas_node::admin::{ChainProbe, LaneProbe};
use scaas_node::breaker::Breaker;
use scaas_node::signer::Signer;
use scaas_node::{
    adapters, admin, chain, config, dex, external_pull, gateway, gwauth, indexer, keys, store,
    submit,
};
use tokio::task::JoinSet;
use tracing::{error, info, warn};

fn arg(args: &[String], name: &str) -> Option<String> {
    args.iter()
        .position(|a| a == name)
        .and_then(|i| args.get(i + 1))
        .cloned()
}

// legacy(R104): every module still runs on the external pull path until P3/P4. `relay` picks the API key.
fn legacy(cfg: &config::Config, relay: bool) -> Result<external_pull::ExternalPull> {
    let o = cfg
        .external_pull
        .as_ref()
        .context("[external_pull] is required on the legacy path (R104)")?;
    external_pull::ExternalPull::new(
        o,
        if relay {
            &o.relay_api_key_env
        } else {
            &o.indexer_api_key_env
        },
    )
}

fn cli_uid() -> String {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata("/proc/self")
        .map(|m| m.uid().to_string())
        .unwrap_or_else(|_| "unknown".into())
}

/// `store init`: một store mới (file 0600). Store đã có ⇒ lỗi; khởi động thường không bao giờ tạo store (F5).
async fn store_init(cfg: &config::Config) -> Result<()> {
    let st = store::create(&cfg.store.url, &format!("cli:{}", cli_uid()))
        .await
        .context("store init")?;
    println!("store {} created", st.identity().store_id);
    Ok(())
}

/// `store restored`: chạy khi node DỪNG (lấy owner lock), ghi audit `cli:<uid>`.
async fn store_restored(cfg: &config::Config) -> Result<()> {
    let uid = cli_uid();
    let st = store::open(&cfg.store.url, &format!("cli:{uid}"))
        .await
        .context("open the store (stop the node first)")?;
    let e = store::AuditEntry {
        actor_kind: "cli".into(),
        sub: Some(uid),
        method: "CLI".into(),
        route: "store restored".into(),
        request_id: format!("cli-{}", std::process::id()),
        ..Default::default()
    };
    let n = st.mark_restored(&e, store::now_ms()).await?;
    println!("store {}: restore_epoch = {n}", st.identity().store_id);
    Ok(())
}

fn lane_label(cc: &config::ChainCfg, s: &scaas_node::signer::LocalSigner) -> String {
    match cc.family.as_str() {
        "evm" | "hedera" => s.address_hex(),
        _ => format!("pk:{}", alloy::hex::encode(s.public_key())),
    }
}

fn keystore_new(args: &[String]) -> Result<()> {
    let kind = arg(args, "--kind").ok_or_else(|| anyhow!("--kind mnemonic|secp256k1|ed25519"))?;
    let out = PathBuf::from(arg(args, "--out").ok_or_else(|| anyhow!("--out <dir>"))?);
    let name = arg(args, "--name").ok_or_else(|| anyhow!("--name <file>"))?;
    let mut secret = zeroize::Zeroizing::new(String::new());
    std::io::stdin().read_to_string(&mut secret)?;
    let pass = zeroize::Zeroizing::new(
        std::env::var("SCAAS_KEYSTORE_PASSPHRASE").context("SCAAS_KEYSTORE_PASSPHRASE")?,
    );
    let bytes: zeroize::Zeroizing<Vec<u8>> = match kind.as_str() {
        "mnemonic" => {
            keys::Seed::from_phrase(secret.trim().as_bytes(), None)?; // checksum + 24 words before writing
            zeroize::Zeroizing::new(secret.trim().as_bytes().to_vec())
        }
        "secp256k1" | "ed25519" => zeroize::Zeroizing::new(secret.trim().as_bytes().to_vec()),
        other => bail!("unknown kind {other}"),
    };
    if kind != "mnemonic" {
        keys::parse_raw_key(&bytes)?;
    }
    keys::write_keystore(&out, &name, &bytes, pass.as_bytes())?;
    println!("wrote {}", out.join(&name).display());
    Ok(())
}

#[tokio::main]
async fn main() -> Result<()> {
    // rustls's provider for any client built outside scaas_rpc::tls (reqwest is built `rustls-no-provider`)
    scaas_rpc::tls::install_default_provider();
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).map(String::as_str) == Some("keystore")
        && args.get(2).map(String::as_str) == Some("new")
    {
        return keystore_new(&args);
    }
    let path = PathBuf::from(arg(&args, "--config").ok_or_else(|| {
        anyhow!("usage: scaas-node [addresses | store init | store restored] --config node.toml")
    })?);
    let cfg = config::Config::load(&path)?;
    if args.get(1).map(String::as_str) == Some("store") {
        return match args.get(2).map(String::as_str) {
            Some("init") => store_init(&cfg).await,
            Some("restored") => store_restored(&cfg).await,
            other => bail!("unknown store command {other:?}: init | restored"),
        };
    }
    // Chỉ địa chỉ được in, không bao giờ bí mật (R60).
    let mut lane_signers = Vec::new();
    for cc in &cfg.chains {
        let signers = cfg
            .lane_signers(cc)
            .with_context(|| format!("keys of {}", cc.chain_key()))?;
        for (s, i) in signers.iter().zip(&cc.lanes) {
            info!(chain = %cc.chain_key(), lane = i, address = %lane_label(cc, s), "relayer lane");
            if args.get(1).map(String::as_str) == Some("addresses") {
                println!("{}\tlane {i}\t{}", cc.chain_key(), lane_label(cc, s));
            }
        }
        lane_signers.push(signers);
    }
    if args.get(1).map(String::as_str) == Some("addresses") {
        return Ok(());
    }
    if cfg.modules.gateway && !cfg.modules.submit {
        bail!("gateway needs the submit module");
    }
    let node_id = std::env::var("SCAAS_NODE_ID").unwrap_or_else(|_| "scaas-node".into());
    // Store v2 (R88): owner lock + fencing epoch, then the R95 bootstrap of the toml lists. A second process on
    // the same store refuses to start here.
    let st = store::open(&cfg.store.url, &format!("{node_id}:{}", std::process::id()))
        .await
        .context("open the store")?;
    let id = st.identity().clone();
    info!(store_id = %id.store_id, incarnation = %id.incarnation, epoch = id.epoch, restore_epoch = id.restore_epoch, "store open");
    let labels: Vec<Vec<String>> = cfg
        .chains
        .iter()
        .zip(&lane_signers)
        .map(|(cc, ss)| ss.iter().map(|s| lane_label(cc, s)).collect())
        .collect();
    let boot = store::bootstrap(st.as_ref(), &cfg.boot_set(&labels), store::now_ms())
        .await
        .context("store bootstrap")?;
    for k in &boot.imported {
        info!(entry = %k, "bootstrap: imported from node.toml");
    }
    // Until runtime reads the store (P3), every consumer still reads node.toml: say so, or an operator who
    // edits toml is told the store wins while toml actually does, and later the edit silently stops applying.
    for k in &boot.drift {
        warn!(entry = %k, "node.toml differs from the store; toml is used for now, the store value takes effect \
                            when runtime reads the store (P3)");
    }
    admin::TOML_DRIFT.store(
        boot.drift.len() as u64,
        std::sync::atomic::Ordering::Relaxed,
    );
    match store::verify_audit(&st.audit_log().await?) {
        Ok(head) => info!(head = %alloy::hex::encode(head), "audit chain head"),
        Err(seq) => error!(seq, "audit chain broken (R110)"),
    }
    let mut gw_chains = HashMap::new();
    let mut gw_families = HashMap::new();
    let mut probes = Vec::new();
    let mut set: JoinSet<Result<()>> = JoinSet::new();
    // ≤ 10 y each (validated), so the casts are exact.
    let (janitor, job_ret, feed_ret) = (
        st.clone(),
        cfg.store.job_retention_secs as i64,
        cfg.store.feed_retention_secs as i64,
    );
    set.spawn(async move {
        // Fenced out or lock lost ⇒ Err ⇒ the process exits (A1.1); the legacy paths stop with it.
        store::janitor(
            janitor,
            Duration::from_secs(2),
            Duration::from_secs(60),
            job_ret,
            feed_ret,
        )
        .await
        .context("store ownership lost")?;
        Err(anyhow!("store janitor ended"))
    });

    for (cc, signers) in cfg.chains.iter().zip(lane_signers) {
        let poll = Duration::from_millis(cc.poll_ms);
        let tokens = Arc::new(RwLock::new(Vec::new()));
        let mut probe_lanes = Vec::new();
        // G2 (§8.4): MỘT tập digest in-flight mỗi chain, chung cho mọi lane.
        let digests = submit::InflightSet::default();
        // plan T28, NODE-GW-0011: the chain's own queue, where the gateway's doors write and its lanes read
        let queue = Arc::new(external_pull::OwnQueue {
            store: st.clone(),
            chain_key: cc.chain_key(),
            labels: (0..signers.len())
                .map(|l| {
                    (
                        format!("{node_id}#{}", cc.lanes[l]),
                        lane_label(cc, &signers[l]),
                    )
                })
                .collect(),
            mem: Default::default(),
        });
        if cc.uses_adapter() {
            let adapter = adapters::build(&cfg.adapter_cfg(cc), &signers)?;
            // plan T28: `POST /v1/ops` serves the families (not Hedera, an EVM-side chain); its `~gateway` jobs reach these
            // lanes through the pull path's own calls (`OwnQueue`)
            let ops = cc.family != "hedera";
            if cfg.modules.submit {
                let mut relay = legacy(&cfg, true)?;
                if ops {
                    relay = relay.with_queue(queue.clone());
                }
                let mut first_breaker = None;
                for lane in 0..signers.len() {
                    let (a, o, w) = (
                        adapter.clone(),
                        relay.clone(),
                        format!("{node_id}#{}", cc.lanes[lane]),
                    );
                    let d = digests.clone();
                    // a group of Algorand holds no slot, so the lane's own depth bounds the ones that wait
                    let max = match cc.family.as_str() {
                        "algorand" => cc.max_inflight,
                        _ => UNSETTLED_MAX,
                    };
                    let open = Unsettled::new(cc.rebuild_pause_secs, max);
                    let k = Arc::new(Mutex::new(Breaker::new(cc.breaker.clone())));
                    if first_breaker.is_none() {
                        first_breaker = Some(k.clone());
                    }
                    probe_lanes.push(LaneProbe {
                        lane: adapter.lanes()[lane].address.clone(),
                        breaker: k.clone(),
                    });
                    set.spawn(async move {
                        lane_runner(a, o, lane, w, poll, k, d, open).await;
                        Err(anyhow!("lane loop ended"))
                    });
                }
                if ops && cfg.modules.gateway {
                    // the registered tokens loaded before the gateway opens (review P15), then every 30 s
                    let key = cc.chain_key();
                    let served = |nc: &external_pull::NodeConfig| match nc
                        .state
                        .as_deref()
                        .unwrap_or("active")
                    {
                        "active" => nc.tokens.iter().map(|t| t.address.clone()).collect(),
                        _ => Vec::new(),
                    };
                    let nc = relay
                        .node_config_ref(key.clone().into(), None, None)
                        .await?;
                    let tokens = Arc::new(RwLock::new(served(&nc)));
                    let (t, n, k) = (tokens.clone(), relay, key.clone());
                    set.spawn(async move {
                        loop {
                            tokio::time::sleep(Duration::from_secs(30)).await;
                            match n.node_config_ref(k.clone().into(), None, None).await {
                                Ok(nc) => {
                                    if let Ok(mut w) = t.write() {
                                        *w = served(&nc);
                                    }
                                }
                                Err(e) => warn!(chain = %k, "token refresh: {e:#}"),
                            }
                        }
                    });
                    gw_families.insert(
                        key,
                        gateway::GwFamily {
                            adapter: adapter.clone(),
                            store: st.clone(),
                            tokens,
                            breaker: first_breaker,
                        },
                    );
                }
            }
            probes.push(ChainProbe {
                key: cc.chain_key(),
                adapter: adapter.clone(),
                max_lag: cc.max_index_lag,
                lanes: probe_lanes,
                failover: cc.failover.clone(),
            });
            if cfg.modules.indexer {
                let idx = legacy(&cfg, false)?;
                let a = adapter.clone();
                set.spawn(async move {
                    index_runner(a, idx, poll).await;
                    Err(anyhow!("indexer loop ended"))
                });
            }
            continue;
        }
        let num = cc.evm_chain_number;
        let mut lanes = chain::Chain::connect_lanes(cc, &signers)?;
        let shared = Arc::new(lanes.remove(0));
        // CTR-UA-0065: the registry line checked on chain and put in generation order before any lane, guard or indexer reads it
        let line = config::read_ua_line(&shared, &cc.ua_registries)
            .await
            .with_context(|| format!("chain {num}: ua_registries"))?;
        let resolved = config::ChainCfg {
            ua_registries: line.iter().map(|g| g.registry).collect(),
            ua_pqz_registries: line.iter().filter(|g| g.pqz).map(|g| g.registry).collect(),
            ua_tx_gas_cap: line.last().map(|g| g.tx_gas_cap),
            ..cc.clone()
        };
        let cc = &resolved;
        if let Some(g) = line.last() {
            info!(chain = num, generations = line.len(), newest = %g.registry, tx_gas_cap = g.tx_gas_cap, "ua registry line");
        }
        let mut first_breaker = None;
        if cfg.modules.submit {
            let relay = legacy(&cfg, true)?.with_queue(queue.clone());
            // Danh sách token NẠP TRƯỚC khi gateway mở (review P15), rồi làm mới mỗi 30 s.
            let nc = relay.node_config(num, None).await?;
            if let Ok(mut w) = tokens.write() {
                *w = nc.submittable_tokens();
            }
            let all = std::iter::once(chain::Chain::connect_lanes(cc, &signers[..1])?.remove(0))
                .chain(lanes);
            for (lane, c) in all.enumerate() {
                let worker = format!("{node_id}#{}", cc.lanes[lane]);
                // T21 L63b: the store journals the lane's own jobs (NODE-JOB-0029 cache parts, `~node`)
                let journal = Some((st.clone(), lane_label(cc, &signers[lane])));
                let s = submit::Submitter::start_with(
                    c,
                    relay.clone(),
                    cc.clone(),
                    worker,
                    digests.clone(),
                    journal,
                )
                .await?;
                probe_lanes.push(LaneProbe {
                    lane: format!("{:#x}", s.address()),
                    breaker: s.breaker(),
                });
                if first_breaker.is_none() {
                    first_breaker = Some(s.breaker());
                }
                set.spawn(async move {
                    submit::run(s, poll).await;
                    Err(anyhow!("submit loop ended"))
                });
            }
            let (t, n) = (tokens.clone(), relay);
            set.spawn(async move {
                loop {
                    tokio::time::sleep(Duration::from_secs(30)).await;
                    match n.node_config(num, None).await {
                        Ok(nc) => {
                            if let Ok(mut w) = t.write() {
                                *w = nc.submittable_tokens();
                            }
                        }
                        Err(e) => warn!(chain = num, "token refresh: {e:#}"),
                    }
                }
            });
        }
        if cfg.modules.indexer {
            let idx = legacy(&cfg, false)?;
            let (c, key) = (shared.clone(), cc.chain_key());
            let router = scaas_node::guard::RelayFee::from_cfg(cc)?.map(|r| r.router);
            let registries = indexer::Line {
                all: cc.ua_registries.clone(),
                pqz: cc.ua_pqz_registries.clone(),
            };
            let st = st.clone();
            set.spawn(async move {
                indexer::run(c, idx, poll, key, router, registries, st).await;
                Err(anyhow!("indexer loop ended"))
            });
        }
        let probe_chain = chain::Chain::connect_lanes(cc, &signers[..1])?;
        let probe = adapters::evm::EvmAdapter::new(cc, probe_chain, tokens.clone())?;
        probes.push(ChainProbe {
            key: cc.chain_key(),
            adapter: Arc::new(probe),
            max_lag: cc.max_index_lag,
            lanes: probe_lanes,
            failover: cc.failover.clone(),
        });
        if cfg.modules.submit {
            // DEX (R35): sổ lệnh bền ở ExternalPull + watcher riêng; settle qua outbox. Lệnh khoá `relayer` =
            // ví lane 0 (RS5-9) mà job outbox chưa ghim được lane (RS5-11) ⇒ DEX chỉ chạy một lane.
            let venue = match cc.dex {
                Some(addr) if cfg.modules.gateway => {
                    if cc.lanes.len() > 1 {
                        bail!("chain {num}: the DEX needs a single relayer lane (RS5-11)");
                    }
                    let relay = legacy(&cfg, true)?;
                    let idx = match cfg.modules.indexer {
                        true => Some(legacy(&cfg, false)?),
                        false => None,
                    };
                    let v = dex::venue::Venue::start(shared.clone(), relay, idx, addr).await?;
                    let lv = v.clone();
                    set.spawn(async move {
                        lv.run_loops(poll).await;
                        Err(anyhow!("dex loop ended"))
                    });
                    Some(v)
                }
                _ => None,
            };
            let guard = Arc::new(scaas_node::guard::Guard::new(cc, tokens.clone())?);
            gw_chains.insert(
                num,
                gateway::GwChain {
                    chain: shared,
                    queue,
                    tokens,
                    dex: venue,
                    breaker: first_breaker,
                    fee_recipient: cc.fee_recipient,
                    guard,
                },
            );
        }
    }
    if cfg.modules.gateway {
        let secret = match &cfg.modules.gateway_secret_env {
            Some(v) => Some(
                std::env::var(v)
                    .with_context(|| format!("environment variable {v} is not set"))?
                    .into_bytes(),
            ),
            None => None,
        };
        let auth = gwauth::Auth::from_mode(&cfg.modules.gateway_auth, secret)?;
        let app = gwauth::wrap(
            gateway::router(gateway::AppState {
                chains: Arc::new(gw_chains),
                families: Arc::new(gw_families),
            }),
            auth,
        );
        let listener = tokio::net::TcpListener::bind(&cfg.modules.gateway_bind).await?;
        info!(bind = %cfg.modules.gateway_bind, "gateway listening");
        set.spawn(async move {
            axum::serve(listener, app).await?;
            Err(anyhow!("gateway stopped"))
        });
    }
    if !cfg.modules.admin_bind.is_empty() {
        let o = legacy(&cfg, !cfg.modules.indexer)?;
        let snap = Arc::new(RwLock::new(admin::Snapshot::default()));
        let listener = tokio::net::TcpListener::bind(&cfg.modules.admin_bind).await?;
        info!(bind = %cfg.modules.admin_bind, "admin listening (/healthz /readyz /metrics)");
        let app = admin::router(snap.clone());
        set.spawn(async move {
            admin::refresh_loop(probes, o, snap).await;
            Err(anyhow!("admin refresh ended"))
        });
        set.spawn(async move {
            axum::serve(listener, app).await?;
            Err(anyhow!("admin server stopped"))
        });
    }
    // Bất kỳ task nào dừng là một sự cố: báo và thoát để supervisor khởi động lại (review P8).
    let err = match set.join_next().await {
        None => return Ok(()), // no module enabled
        Some(Ok(Ok(()))) => anyhow!("a module exited"),
        Some(Ok(Err(e))) => e,
        Some(Err(e)) => anyhow!("a module panicked: {e}"),
    };
    error!("{err:#}");
    Err(err)
}
