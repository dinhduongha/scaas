// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The PQZ pool in the SDK (PQZ anonymity L4; PQP-0117). The SDK derives no key, opens no delivery and computes no root: every
//! one is `scaas-ua`'s. PQZ ≠ Zether. UNAUDITED.
// the scan (Task 10) and the operation call these; until they land only their tests do
#![cfg_attr(not(test), allow(dead_code))]

pub(crate) mod gas;
pub(crate) mod keys;
pub(crate) mod price;
pub(crate) mod tax;
pub(crate) mod verifier;
