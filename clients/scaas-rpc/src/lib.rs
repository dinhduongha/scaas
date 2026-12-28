// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! `scaas-rpc`: the one network crate (CLI-RPC-0001, docs/clients/scaas-rpc.md; spec docs/superpowers/specs/2026-11-17-scaas-rpc.md).
//! The endpoint list and its read and write rules (ARCH-POS-0015: failover by default, strict majority as an option), a bounded
//! transport, a reader per chain family (EVM first), the scaas-node client. It holds no key and signs nothing. Compiles for
//! wasm32, not run there. UNAUDITED.
#![forbid(unsafe_code)]

#[cfg(feature = "algorand")]
pub mod algorand;
#[cfg(feature = "aptos")]
pub mod aptos;
#[cfg(feature = "arweave")]
pub mod arweave;
#[cfg(feature = "bitcoin")]
pub mod bitcoin;
#[cfg(feature = "ton")]
pub mod boc;
#[cfg(feature = "cosmos")]
pub mod cosmos;
pub mod endpoint;
pub mod error;
#[cfg(feature = "evm")]
pub mod evm;
pub mod family;
pub mod file;
#[cfg(feature = "evm")]
pub mod hedera;
pub mod http;
#[cfg(feature = "near")]
pub mod near;
#[cfg(feature = "node-client")]
pub mod node;
pub mod pool;
#[cfg(feature = "solana")]
pub mod solana;
#[cfg(feature = "soroban")]
pub mod soroban;
#[cfg(feature = "substrate")]
pub mod substrate;
#[cfg(feature = "sui")]
pub mod sui;
#[cfg(not(target_arch = "wasm32"))]
pub mod tls;
#[cfg(feature = "ton")]
pub mod ton;
#[cfg(feature = "node-client")]
pub mod verify;
#[cfg(feature = "node-client")]
pub mod verify_store;

pub use endpoint::{
    Class, Endpoint, EndpointAuth, Fanout, Label, ListConfig, NodeList, Policy, Purpose, Secret,
};
pub use error::{EndpointFailure, FailureKind, RpcError};
/// For the layer above, which keeps no dependency of its own for it: a read's independent requests, sent together.
#[doc(hidden)]
pub use futures::future::join_all;
