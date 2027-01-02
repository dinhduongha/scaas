// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! `scaas-pqz-verifier [config.toml]` (default `pqz-verifier.toml`): the reference PQZ verifier (off-chain). UNAUDITED.

use std::net::SocketAddr;
use std::sync::Arc;

use anyhow::Context;
use scaas_pqz_verifier::{chain::Rpc, http, Config, Service};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    // rustls's provider for any client built outside scaas_rpc::tls (reqwest is built `rustls-no-provider`)
    scaas_rpc::tls::install_default_provider();
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();
    let path = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "pqz-verifier.toml".into());
    let cfg =
        Config::parse(&std::fs::read_to_string(&path).with_context(|| format!("reading {path}"))?)?;
    // one key source (VS-0014): the keystore (its password from a variable or a file) or the seed file; the password,
    // the seed and the key's secret bytes are zeroed copies, kept only until the key is built (CTR-PQZ-0028 Change); the
    // process environment keeps its own copy of a password given as a variable. The key is the configured kind
    // (mldsa65 by default, through ua-rs)
    let signer = cfg.verdict_key()?;
    // T13 S11: block 0 of every node derives the pinned chain_uid (NET-ALL-0022)
    let rpc = Rpc::connect_pinned(&cfg.rpc_urls, cfg.chain_id, cfg.chain_uid).await?;
    scaas_pqz_verifier::check_pins(&rpc, &cfg).await?;
    // Q11: the verifier's own UA is registered with this key (and, without a precompile, its key cached) before it serves,
    // read by the configured policy (review CX-4)
    scaas_pqz_verifier::check_verifier_ua(&rpc, &*signer, cfg.registry, cfg.rpc_policy).await?;
    let chain_id = cfg.chain_id;
    let svc = Service::new(
        Arc::new(rpc),
        Arc::new(scaas_pqz_verifier::offchain),
        signer,
        &cfg,
    )?;
    let svc = Arc::new(svc.with_stores(cfg.stores()?));
    // the records' own work (VS-0023), first before it serves: a record store that cannot be opened is no start
    svc.upkeep().await.context("record_store")?;
    let pause = std::time::Duration::from_millis(cfg.poll_ms);
    let records = svc.clone();
    tokio::spawn(async move { records.keep(pause).await });
    let proofs = svc.clone();
    tokio::spawn(async move { proofs.keep_proofs(pause).await });
    // each store its own loop (VS-0019)
    for i in 0..svc.stores().len() {
        let svc = svc.clone();
        tokio::spawn(async move { svc.poll(&svc.stores()[i], pause).await });
    }
    tracing::info!(verifier = %svc.ua(), key = %cfg.start_note(), set = pqz_ffi::stmt::SET, chain_id, registry = %cfg.registry,
        bind = %cfg.bind, "scaas-pqz-verifier");
    let listener = tokio::net::TcpListener::bind(cfg.bind).await?;
    axum::serve(
        listener,
        http::router(svc, &cfg).into_make_service_with_connect_info::<SocketAddr>(),
    )
    .await?;
    Ok(())
}
