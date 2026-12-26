// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! An exclusion once its family's checks have passed, one for both pool families (CTR-GOV-0034, CTR-GOV-0038): what every
//! key that signs one signs, a single key's or an `msig`'s members'.
//!
//! Only the families' own calls make a [`CheckedExclusion`] (`wallet::check_exclude`, `facade::pqz_pool::check_exclude`):
//! each builds the router's struct from the named fields and refuses it unless it is what was shown, so no key is asked for
//! an exclusion that was not. The contract asks the registry for `from`'s authorization under `PURPOSE_METATX` over the
//! struct's digest: a single key signs `uaMessage(kind, PURPOSE_METATX, digest)`, an `msig`'s member the member message
//! over the `msig`'s own `uaMessage` of the same two (CTR-UA-0009). The generic routes refuse both structs for every key
//! (`policy.rs` `pool_struct`). UNAUDITED.
use super::uasig::{msig_slot_sig_current, signer_id, Slot};
use super::{encode_atom, metatx_sig, Error, Result, Signer, TypedData};
use crate::ua_portable::{Inner, MemberSig, MsigAt, UASig};
use crate::{derive_ua, purpose_tag, Domain};

/// The `msig` kind (CTR-UA-0009).
const MSIG: u16 = 0x0120;

/// An exclusion that is what its signer was shown: the router's struct and its digest.
#[derive(Clone, Debug)]
pub struct CheckedExclusion {
    td: TypedData,
    digest: [u8; 32],
    from: [u8; 32],
}

impl CheckedExclusion {
    /// `td` of digest `digest`, its family's checks done. `Argument`: any other struct than the two exclusions, a chain word
    /// that is not the domain's (the router refuses it, CTR-GOV-0034).
    pub(crate) fn new(td: TypedData, digest: [u8; 32]) -> Result<Self> {
        if !matches!(
            td.primary_type(),
            "UAZetherPoolExclude" | "UAPqzPoolExclude"
        ) {
            return Err(Error::Argument);
        }
        let word = |v| encode_atom("bytes32", v);
        if word(td.message().get("chainUid"))? != word(td.domain().get("salt"))? {
            return Err(Error::Argument);
        }
        let from = word(td.message().get("from"))?;
        Ok(Self { td, digest, from })
    }

    /// The router's struct, its unbound `relayer` and `feeRecipient` zero.
    pub fn typed_data(&self) -> &TypedData {
        &self.td
    }

    /// What the contract asks an authorization of, under `PURPOSE_METATX`.
    pub fn digest(&self) -> [u8; 32] {
        self.digest
    }

    /// A single key's `UASig`: a UA key under `PURPOSE_METATX`, a native EVM key over the digest itself. `Argument`, nothing
    /// signed: an exclusion `from` another id than the key's.
    pub(crate) fn sign(&self, key: &dyn Signer) -> Result<UASig> {
        if signer_id(&key.key_ref())? != self.from {
            return Err(Error::Argument);
        }
        metatx_sig(key, &self.td, &self.digest)
    }

    /// One slot's `MemberSig` of the `msig` whose first structure is `first`, combined by [`super::msig_combine`] with the
    /// others'. `current`, `inner`, `domain` (the registry's, which a native member signs in) and `slot`: as
    /// [`super::msig_slot_sig_current`]. `Argument`, nothing signed: an exclusion `from` another id than this `msig`'s, a
    /// disabled slot.
    pub fn sign_slot(
        &self,
        first: &[u8],
        current: &MsigAt,
        inner: &Inner,
        domain: Option<&Domain>,
        slot: &Slot,
    ) -> Result<MemberSig> {
        if derive_ua(MSIG, first, false)? != self.from {
            return Err(Error::Argument);
        }
        msig_slot_sig_current(
            first,
            current,
            inner,
            &purpose_tag("metatx")?,
            &self.digest,
            domain,
            None,
            slot,
        )
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    /// No other struct is made a checked exclusion of: `UAUnfreeze` has every word an exclusion is read for, so its name alone
    /// refuses it; the controls are the two.
    #[test]
    fn only_the_two_exclusions() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../smartcontracts/vectors/typed/typed_ops.json"
        );
        let v: serde_json::Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
        let of = |name: &str| {
            let mut m = v["ops"][name]["message"].clone();
            *m.get_mut("chainUid").unwrap() = crate::wallet::to_hex(&[2; 32]).into();
            let td = crate::wallet::scaas_typed_data(
                name,
                Some("SCaaS GovernanceRouter"),
                &[1; 20],
                1,
                &[2; 32],
                &m,
            );
            let td = td.unwrap();
            let digest = td.digest().unwrap();
            CheckedExclusion::new(td, digest).err()
        };
        assert_eq!(of("UAUnfreeze"), Some(Error::Argument), "another struct");
        assert_eq!(of("UAPqzPoolExclude"), None);
        assert_eq!(of("UAZetherPoolExclude"), None);
    }
}
