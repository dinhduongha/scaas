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
    // the password (its bytes, no value in any error) and the key's secret bytes are zeroed copies, kept only until the
    // key is built (CTR-PQZ-0028 Change); the process environment keeps its own copy of the password. The keystore's 32
    // bytes are read as the configured kind (VS-0014: mldsa65 by default, through ua-rs)
    let password = scaas_pqz_verifier::password_from_env(&cfg.keystore_password_env)?;
    let signer = scaas_pqz_verifier::load_keystore(&cfg.keystore, &password[..], cfg.key_kind()?)?;
    drop(password);
    // T13 S11: block 0 of every node derives the pinned chain_uid (NET-ALL-0022)
    let rpc = Rpc::connect_pinned(&cfg.rpc_urls, cfg.chain_id, cfg.chain_uid).await?;
    scaas_pqz_verifier::check_pins(&rpc, &cfg).await?;
    let chain_id = cfg.chain_id;
    let svc = Arc::new(Service::new(
        Arc::new(rpc),
        Arc::new(scaas_pqz_verifier::offchain),
        signer,
        &cfg,
    ));
    tracing::info!(verifier = %svc.ua(), kind = %cfg.key_kind, set = pqz_ffi::stmt::SET, chain_id, registry = %cfg.registry,
        bind = %cfg.bind, "scaas-pqz-verifier");
    let listener = tokio::net::TcpListener::bind(cfg.bind).await?;
    axum::serve(
        listener,
        http::router(svc, &cfg).into_make_service_with_connect_info::<SocketAddr>(),
    )
    .await?;
    Ok(())
}
