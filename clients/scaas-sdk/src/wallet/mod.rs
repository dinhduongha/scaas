// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! `wallet` (spec §8; CLI-SDK-0008, CLI-SDK-0009, CLI-SDK-0015, CLI-SDK-0016; plan T11): the chain profile's checks, tokens, balances and the
//! EVM native send. A gateway or a token whose `chain_uid` is not the chain profile's is refused (`ChainProfileMismatch`) before it is used;
//! a token off the chain profile's reviewed list is `unlisted`, its name and symbol bounded and stripped, never shown without the
//! mark. Values are decimal strings of the smallest unit; no floating point. UNAUDITED.
pub(crate) mod balances;
pub(crate) mod families;
pub(crate) mod handoff;
#[cfg(feature = "evm")]
pub(crate) mod history;
pub(crate) mod native;
#[cfg(feature = "evm")]
pub(crate) mod native_evm;
#[cfg(feature = "evm")]
pub(crate) mod ops;
#[cfg(feature = "evm")]
pub(crate) mod public_wraps;
#[cfg(feature = "raw-native")]
mod raw;
#[cfg(feature = "evm")]
pub(crate) mod tokens;

pub use balances::{Balances, TokenBalance};
#[cfg(feature = "soroban")]
pub use families::soroban_ops::{
    HandOff, NativeCost, SorobanImportExpect, SorobanNativeQuote, SorobanNativeSend, SorobanOpKind,
    SorobanOpRequest, SorobanPath, SorobanPrepared, SorobanQuote,
};
pub use handoff::{SignedOpBlob, HANDOFF_MAX};
#[cfg(feature = "evm")]
pub use history::{Cursor, HistoryItem, HistoryPage, OpItem};
pub use native::{NativeAddress, NativeKeyRef};
#[cfg(feature = "evm")]
pub use native_evm::{NativeQuote, NativeSend};
#[cfg(feature = "evm")]
pub use ops::*;
#[cfg(feature = "evm")]
pub use public_wraps::{
    CreatePublicWraps, NotNow, NotPossible, PublicWrapFacts, PublicWrapPlaces, PublicWrapResult,
    PublicWrapWarning, PublicWraps, PublicWrapsCreated, WrapKind,
};
#[cfg(feature = "raw-native")]
pub use raw::{AllowRawNative, NativeSignRequest};
#[cfg(feature = "evm")]
pub use tokens::TokenInfo;

use crate::Sdk;
use std::sync::Arc;

/// The wallet module.
#[derive(Clone)]
pub struct Wallet {
    pub(crate) sdk: Arc<Sdk>,
}

#[cfg_attr(frb_expand, doc = frb_hint!(ignore))]
impl Sdk {
    /// The wallet module (spec §8).
    pub fn wallet(self: &Arc<Self>) -> Arc<Wallet> {
        Arc::new(Wallet { sdk: self.clone() })
    }
}
