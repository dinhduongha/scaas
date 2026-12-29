// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The endpoints screen (spec §7, CLI-TUI-0006, CLI-RPC-0004, CLI-RPC-0005, CLI-RPC-0011): per chain profile in use, its RPC policy with
//! `n` and what it tolerates, the RPC list and the gateway list apart, per endpoint its index, label, class, host (userinfo,
//! port, path and query dropped; an IDN as punycode) or the label only (`show = "label"`), "decides" on the first of each
//! list, and its health as the SDK reports it. The model holds no URL: the host is cut out when it is built. UNAUDITED.

use crate::config::{Added, List, Show};
use crate::ui::text::{inert_name, Inert};
use scaas_rpc::{Class, FailureKind, Policy};
use scaas_sdk::ChainProfile;

/// One endpoint as the screen draws it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Endpoint {
    pub index: usize,
    pub label: Inert,
    pub class: &'static str,
    /// the host (punycode for an IDN), or none: shown by its label only
    pub host: Option<Inert>,
    /// the last failure the SDK's errors named for this endpoint (RPC lists only)
    pub failed: Option<FailureKind>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainProfileView {
    pub key: String,
    pub name: Inert,
    pub chain_id: Option<u64>,
    pub policy: Policy,
    pub rpc: Vec<Endpoint>,
    pub gateways: Vec<Endpoint>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Endpoints {
    pub chain_profiles: Vec<ChainProfileView>,
    /// the first document line the last completed frame drew
    pub top: usize,
}

/// The host of `url` as `url` parses it: no userinfo, port, path or query; an IDN in its ASCII (punycode) form. None when it
/// does not parse (the SDK refuses such a URL at `Sdk::open`).
pub fn host(url: &str) -> Option<String> {
    url::Url::parse(url).ok()?.host_str().map(str::to_owned)
}

pub fn class(c: Class) -> &'static str {
    match c {
        Class::Named => "named",
        Class::Default => "default",
        Class::Discovered => "discovered",
    }
}

/// What a failure kind says, in words; "dropped" where the SDK drops the endpoint for good (another chain).
pub fn failure(k: FailureKind) -> &'static str {
    match k {
        FailureKind::Transport => "transport failed",
        FailureKind::Timeout => "timed out",
        FailureKind::Http => "an HTTP error",
        FailureKind::AnswerTooLarge => "answer too large",
        FailureKind::AnswerTooDeep => "answer too deep",
        FailureKind::AnswerMalformed => "answer malformed",
        FailureKind::WrongChain => "another chain: dropped",
        FailureKind::IdentityUnread => "its chain identity could not be read",
        FailureKind::ChainIdentityUnreadable => "no block 0 and no checkpoint: dropped",
        FailureKind::BehindHead => "behind the head",
        FailureKind::BlockChanged => "its block changed during the read",
        FailureKind::FailoverRevert => "a revert from a later endpoint (no verdict)",
        FailureKind::AnswerRefused => "its answer failed the check",
        FailureKind::RowExpiry => "a store's row out of its time window",
        FailureKind::NoCredential => "no credential for a store's row",
    }
}

/// `n` endpoints under `policy`: how a read stands and what it tolerates (CLI-RPC-0004, CLI-RPC-0005).
pub fn tolerance(policy: Policy, n: usize) -> String {
    match policy {
        Policy::Failover => "failover: each read is answered by one endpoint, in list order".into(),
        Policy::StrictMajority => {
            let need = n / 2 + 1;
            let mut s =
                format!("strict_majority, n = {n}: a read stands on {need} equal answers; ");
            // `push_str`, not `+=`: another `AddAssign` impl for `String` in the graph (matrix-sdk's) defeats the coercion
            s.push_str(&match n.div_ceil(2).saturating_sub(1) {
                0 if n == 2 => {
                    "detects one liar, tolerates no failure (tolerating one needs n >= 3)"
                        .to_string()
                }
                0 => "tolerates no failure".to_string(),
                t => format!("tolerates {t} endpoint(s) failing or lying"),
            });
            if n >= 4 && n.is_multiple_of(2) {
                s += "; an even n adds nothing over n - 1";
            }
            s
        }
    }
}

fn rows(
    list: &[scaas_sdk::EndpointConfig],
    key: &str,
    which: List,
    added: &[Added],
) -> Vec<Endpoint> {
    list.iter()
        .enumerate()
        .map(|(i, e)| {
            let label_only = added.iter().any(|a| {
                a.chain_profile == key && a.list == which && a.index == i && a.show == Show::Label
            });
            Endpoint {
                index: i,
                label: inert_name(e.label.as_deref().unwrap_or("(no label)")),
                class: class(e.class),
                host: (!label_only)
                    .then(|| host(&e.url))
                    .flatten()
                    .map(|h| inert_name(&h)),
                failed: None,
            }
        })
        .collect()
}

impl Endpoints {
    /// The chain profiles in use, after the overlay (`added`: where it put its endpoints and how each is shown).
    pub fn of(chain_profiles: &[ChainProfile], added: &[Added]) -> Endpoints {
        Endpoints {
            chain_profiles: chain_profiles
                .iter()
                .map(|p| ChainProfileView {
                    key: p.key.clone(),
                    name: inert_name(&p.key),
                    chain_id: p.chain_id,
                    policy: p.rpc_policy,
                    rpc: rows(&p.rpc, &p.key, List::Rpc, added),
                    gateways: rows(&p.gateways, &p.key, List::Gateways, added),
                })
                .collect(),
            top: 0,
        }
    }

    /// The SDK's error named endpoint `index` of `chain`'s RPC list as failed with `kind`.
    pub fn failed(&mut self, chain: &str, index: usize, kind: FailureKind) {
        let e = self
            .chain_profiles
            .iter_mut()
            .find(|p| p.key == chain)
            .and_then(|p| p.rpc.get_mut(index));
        if let Some(e) = e {
            e.failed = Some(kind);
        }
    }
}

/// Per chain profile, its gateways' labels in its order (the quote names them by index; CLI-TUI-0006: the fan-out is the chain profile's).
pub fn gateway_labels(
    chain_profiles: &[ChainProfile],
) -> std::collections::BTreeMap<String, Vec<Inert>> {
    chain_profiles
        .iter()
        .map(|p| {
            let labels = p
                .gateways
                .iter()
                .map(|g| inert_name(g.label.as_deref().unwrap_or("(no label)")))
                .collect();
            (p.key.clone(), labels)
        })
        .collect()
}
