// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! src/tls.rs, the one TLS setup of every native client: ring + webpki-roots. A public chain verifies through it (a
//! wrong name and an expired time do not: the positive check can fail); a self-signed chain does not; a client and an
//! alloy provider built through it refuse a local server whose CA it does not hold, while the same server answers a client
//! that trusts that CA (the control).
use std::sync::Arc;
use std::time::Duration;

use alloy::providers::{Provider, ProviderBuilder};
use rustls::client::danger::ServerCertVerifier;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use scaas_rpc::tls;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// letsencrypt.org's chain as served on 2026-11-29 (leaf, YE2, Root YE, ISRG Root X2 cross-signed by ISRG Root X1)
const CHAIN: &[u8] = include_bytes!("fixtures/letsencrypt-org-chain.pem");
/// 2026-11-29T00:00:00Z, inside the leaf's validity (2026-11-03 .. 2027-02-01)
const AT: u64 = 1_795_910_400;
/// 2027-02-02T00:00:00Z, after the leaf expired
const AFTER: u64 = 1_801_526_400;

fn verify(chain: &[CertificateDer<'_>], name: &str, at: u64) -> Result<(), rustls::Error> {
    tls::verifier()
        .verify_server_cert(
            &chain[0],
            &chain[1..],
            &ServerName::try_from(name.to_owned()).unwrap(),
            &[],
            UnixTime::since_unix_epoch(Duration::from_secs(at)),
        )
        .map(|_| ())
}

#[test]
fn a_webpki_roots_chain_verifies_and_a_wrong_name_or_time_does_not() {
    let chain: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(CHAIN)
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(chain.len(), 4);
    verify(&chain, "letsencrypt.org", AT).expect("chains to ISRG Root X1 of webpki-roots");
    assert!(verify(&chain, "example.org", AT).is_err());
    assert!(verify(&chain, "letsencrypt.org", AFTER).is_err());
}

/// a CA and a `localhost` leaf it signs, neither in webpki-roots
fn local_ca() -> (
    CertificateDer<'static>,
    CertificateDer<'static>,
    PrivateKeyDer<'static>,
) {
    let ca_key = rcgen::KeyPair::generate().unwrap();
    let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca = params.clone().self_signed(&ca_key).unwrap();
    let issuer = rcgen::Issuer::new(params, &ca_key);
    let leaf_key = rcgen::KeyPair::generate().unwrap();
    let leaf = rcgen::CertificateParams::new(vec!["localhost".to_owned()])
        .unwrap()
        .signed_by(&leaf_key, &issuer)
        .unwrap();
    (
        ca.der().clone(),
        leaf.der().clone(),
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der())),
    )
}

#[test]
fn a_chain_outside_webpki_roots_is_an_unknown_issuer() {
    let (ca, leaf, _) = local_ca();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let err = verify(&[leaf, ca], "localhost", now).unwrap_err();
    assert_eq!(
        err,
        rustls::Error::InvalidCertificate(rustls::CertificateError::UnknownIssuer)
    );
}

/// a TLS server on 127.0.0.1 answering every request with one JSON-RPC result (chain id 1)
async fn serve(leaf: CertificateDer<'static>, key: PrivateKeyDer<'static>) -> u16 {
    let cfg = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(vec![leaf], key)
    .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(cfg));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let (tcp, _) = listener.accept().await.unwrap();
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(mut s) = acceptor.accept(tcp).await else {
                    return;
                };
                let mut buf = vec![0u8; 8192];
                let _ = s.read(&mut buf).await;
                let body = r#"{"jsonrpc":"2.0","id":0,"result":"0x1"}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes()).await;
                let _ = s.shutdown().await;
            });
        }
    });
    port
}

#[tokio::test]
async fn the_helper_client_and_alloy_provider_refuse_an_untrusted_server() {
    let (ca, leaf, key) = local_ca();
    let port = serve(leaf, key).await;
    let url = format!("https://localhost:{port}/");
    // control: a client trusting the local CA, same provider, reaches the server
    let mut roots = rustls::RootCertStore::empty();
    roots.add(ca).unwrap();
    let trusting = reqwest::Client::builder()
        .tls_backend_preconfigured(
            rustls::ClientConfig::builder_with_provider(Arc::new(
                rustls::crypto::ring::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth(),
        )
        .build()
        .unwrap();
    assert!(trusting
        .get(&url)
        .send()
        .await
        .unwrap()
        .status()
        .is_success());
    let ok = ProviderBuilder::new()
        .disable_recommended_fillers()
        .connect_reqwest(trusting, url.parse().unwrap());
    assert_eq!(ok.get_chain_id().await.unwrap(), 1);
    // the helper's client and an alloy provider over it refuse the same server
    let err = tls::client().get(&url).send().await.unwrap_err();
    assert!(err.is_connect(), "{err:?}");
    let refused = ProviderBuilder::new()
        .disable_recommended_fillers()
        .connect_reqwest(tls::client(), url.parse().unwrap());
    assert!(refused.get_chain_id().await.is_err());
    // the builder under Http::new refuses it too
    assert!(tls::client_builder()
        .build()
        .unwrap()
        .get(&url)
        .send()
        .await
        .is_err());
}

#[test]
fn install_default_provider_lets_a_bare_client_build() {
    tls::install_default_provider();
    tls::install_default_provider();
    let _ = reqwest::Client::new();
}
