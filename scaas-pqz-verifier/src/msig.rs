// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! A member's part (VS-0050, VS-0051): what this signer signs where a request names the `msig` it is a configured member of. It serves
//! such a request on its own, as it serves one that names itself; the parts are put together by the client. UNAUDITED.

use alloy::primitives::{keccak256, Address, B256};
use alloy::sol_types::{Eip712Domain, SolStruct};
use serde::Deserialize;

use crate::{abi::UAAuth, purpose_pqz_verdict, registry_domain, Config};

/// The most members an `msig` has.
const MEMBERS_MAX: u16 = 16;

/// The `msig` verifier this signer is a member of, as the operator states it: no chain is asked, and a wrong statement makes parts no
/// registry accepts.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MsigConfig {
    /// the `msig`'s UA, the `verifier` its requests name
    pub ua: B256,
    /// this signer's slot in its structure
    pub index: u16,
    /// the registry that holds the `msig` and its generation, where that is not the pinned one: an `msig` of generation 1 checked
    /// through generation 2 has its members sign in generation 1's domain (CTR-UA-0060)
    #[serde(default)]
    pub registry: Option<Address>,
    #[serde(default)]
    pub registry_generation: Option<u8>,
}

impl MsigConfig {
    pub(crate) fn check(&self) -> anyhow::Result<()> {
        anyhow::ensure!(!self.ua.is_zero(), "msig.ua: required, non-zero");
        anyhow::ensure!(
            self.index < MEMBERS_MAX,
            "msig.index: 0 to {}",
            MEMBERS_MAX - 1
        );
        let holder = (self.registry, self.registry_generation);
        let whole = matches!(holder, (None, None) | (Some(_), Some(1..=16)));
        anyhow::ensure!(
            whole,
            "msig.registry and msig.registry_generation: both or neither"
        );
        Ok(())
    }
}

/// This signer as a member.
pub(crate) struct Member {
    pub ua: B256,
    pub index: u16,
    /// the `UAAuth` domain of the registry that holds the `msig`
    pub registry: Eip712Domain,
}

impl Member {
    pub fn of(cfg: &Config) -> Option<Self> {
        let m = cfg.msig.as_ref()?;
        let (generation, at) = (m.registry_generation, m.registry);
        Some(Self {
            ua: m.ua,
            index: m.index,
            registry: registry_domain(
                generation.unwrap_or(cfg.registry_generation),
                cfg.chain_id,
                at.unwrap_or(cfg.registry),
                cfg.chain_uid,
            ),
        })
    }

    /// What this member signs for the verdict of digest `verdict`, under [`purpose_member`].
    pub fn digest(&self, verdict: B256) -> B256 {
        member_digest(self.ua, purpose_pqz_verdict(), verdict)
    }
}

/// `PURPOSE_MEMBER` (`UAKinds`).
pub fn purpose_member() -> B256 {
    keccak256("scaas.ua.purpose.member.v1")
}

/// `memberDigest(msig, uaMessage(MSIG, purpose, digest))` (`UAKinds`).
pub fn member_digest(msig: B256, purpose: B256, digest: B256) -> B256 {
    let tags = [keccak256("scaas.ua.msg.v1"), keccak256("scaas.ua.msig.v1")];
    let message = keccak256([tags[0], tags[1], purpose, digest].concat());
    keccak256([msig, message].concat())
}

/// What a native member signs: `UAAuth(member, PURPOSE_MEMBER, md)` in the domain `registry`.
pub fn member_auth_digest(registry: &Eip712Domain, member: B256, md: B256) -> B256 {
    let auth = UAAuth {
        ua: member,
        purpose: purpose_member(),
        digest: md,
    };
    auth.eip712_signing_hash(registry)
}
