// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The one TLS setup of every native HTTP client (reqwest 0.13): rustls with the *ring* provider and the bundled Mozilla
//! roots of `webpki-roots`, as reqwest 0.12's `rustls-tls` was. No OS trust store, no aws-lc-rs. reqwest is built
//! `rustls-no-provider`, so a client built any other way (`reqwest::Client::new()`, alloy's `connect_http`) panics unless
//! a process-wide provider is installed: binaries call [`install_default_provider`] first, tests build their clients here.
use std::sync::Arc;

use rustls::client::WebPkiServerVerifier;
use rustls::crypto::CryptoProvider;

fn provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// The server-certificate verifier every client uses: webpki over `webpki_roots::TLS_SERVER_ROOTS`, ring signatures.
pub fn verifier() -> Arc<WebPkiServerVerifier> {
    let roots = rustls::RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    };
    WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider())
        .build()
        .expect("webpki-roots is a non-empty root store")
}

/// The rustls client configuration behind [`client_builder`]: TLS 1.2 and 1.3, [`verifier`], no client certificate.
pub fn client_config() -> rustls::ClientConfig {
    rustls::ClientConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .expect("ring supports the default protocol versions")
        .with_webpki_verifier(verifier())
        .with_no_client_auth()
}

/// A reqwest builder with [`client_config`] preconfigured; it needs no process-wide provider.
pub fn client_builder() -> reqwest::ClientBuilder {
    reqwest::Client::builder().tls_backend_preconfigured(client_config())
}

/// A default client over [`client_builder`] (tests, helpers that set nothing else).
pub fn client() -> reqwest::Client {
    client_builder()
        .build()
        .expect("a preconfigured rustls client builds")
}

/// Installs ring as the process's rustls provider, for clients built outside this module; a second call is a no-op.
pub fn install_default_provider() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}
