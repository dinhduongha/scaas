// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The three pool handles and their tier (PQZ anonymity L4 Task 16; PQP-0116's last row, PQP-0126): every call of the pool that
//! `scaas-ua` answers passes here, and a call a view handle may not make is refused by [`Tier::may`] before anything is read.
//! UNAUDITED.
use crate::confidential::pool_shelf::json_bytes;
use crate::text::hex;
use crate::SdkError;
use scaas_ua::facade::pqz_pool::{
    pqz_pool_call, PqzPoolFull, PqzPoolHandles, PqzPoolIncoming, PqzPoolSpend,
};
use serde_json::{json, Value};
use zeroize::Zeroizing;

pub(crate) type W = [u8; 32];

/// A pool: the chain's word and the token.
pub(crate) type Pool = (W, [u8; 20]);

/// The payment KEM family of the PQZ pool (PQP-0080).
pub(crate) const FAMILY: u8 = 2;

/// What a handle holds, from the strongest.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Tier {
    Spend,
    Full,
    /// the shared incoming key
    Incoming,
    /// the incoming key of one payment KEM version
    Version(u64),
}

/// The calls PQP-0116's last row refuses on a view handle: each proves, signs or seals for another party.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
// the calls that take a seed name none: no view handle comes to them
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) enum Restricted {
    DepositHidden,
    DepositComplete,
    RequestAuth,
    RequestReview,
    PayoutReview,
    DepositPublic,
    Withdraw,
    Ragequit,
    RagequitProve,
    RagequitSign,
    ResendOpening,
    PublishKem,
    PublishRequest,
    CustodyAttest,
    LinkProof,
}

impl Tier {
    /// The gate of a [`Restricted`] call, the first line of each: `AnonTierRefused` on every view handle.
    pub(crate) fn may(self, _call: Restricted) -> Result<(), SdkError> {
        match self {
            Tier::Spend => Ok(()),
            Tier::Full | Tier::Incoming | Tier::Version(_) => Err(SdkError::AnonTierRefused),
        }
    }

    /// Whether this tier exports `form`: always one strictly below its own (PQP-0126), else `AnonTierRefused`.
    pub(crate) fn may_export(self, form: Tier) -> Result<(), SdkError> {
        let ok = match self {
            Tier::Spend => form != Tier::Spend,
            Tier::Full => matches!(form, Tier::Incoming | Tier::Version(_)),
            Tier::Incoming => matches!(form, Tier::Version(_)),
            Tier::Version(_) => false,
        };
        ok.then_some(()).ok_or(SdkError::AnonTierRefused)
    }
}

/// A pool handle of an open wallet.
pub(crate) enum Handle {
    Spend(PqzPoolSpend),
    Full(PqzPoolFull),
    Incoming(PqzPoolIncoming),
}

impl Handle {
    /// `cmd` of `scaas-ua`'s pool door on this handle.
    pub(crate) fn call(
        &self,
        cmd: &str,
        body: &Value,
        keys: &PqzPoolHandles<'_>,
    ) -> Result<Value, SdkError> {
        let b = bytes(body)?;
        answer(&Zeroizing::new(match self {
            Handle::Spend(h) => h.pool_call(cmd, &b, keys)?,
            Handle::Full(h) => h.pool_call(cmd, &b, keys)?,
            Handle::Incoming(h) => h.pool_call(cmd, &b, keys)?,
        }))
    }
}

/// `cmd` of the pool door on no handle.
pub(crate) fn free(cmd: &str, body: &Value, keys: &PqzPoolHandles<'_>) -> Result<Value, SdkError> {
    answer(&Zeroizing::new(pqz_pool_call(cmd, &bytes(body)?, keys)?))
}

/// The field `k` of the object `v`, set to `x`.
pub(crate) fn set(v: &mut Value, k: &str, x: Value) -> Result<(), SdkError> {
    let o = v.as_object_mut().ok_or(SdkError::Internal)?;
    o.insert(k.into(), x);
    Ok(())
}

/// A command's body: it may carry amounts and a request.
pub(crate) fn bytes(v: &Value) -> Result<Zeroizing<Vec<u8>>, SdkError> {
    json_bytes(v)
}

pub(crate) fn answer(s: &str) -> Result<Value, SdkError> {
    serde_json::from_str(s).map_err(|_| SdkError::Internal)
}

/// The token as the pool door takes it: its pool, the build's set, and its hash instance as `poolConfig()` read it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Token {
    pub pool: Pool,
    pub set: String,
    pub hash_matrix: u8,
    pub pool_psid: W,
}

impl Token {
    pub(crate) fn json(&self) -> Value {
        json!({"chainUid": hex(&self.pool.0), "token": hex(&self.pool.1), "set": self.set,
            "hashMatrix": self.hash_matrix, "poolPsid": hex(&self.pool_psid)})
    }
}
