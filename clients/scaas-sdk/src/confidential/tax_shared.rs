// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! What the taxed payments of both families read and judge alike (PTX-0043, ZTX-0005): how the build read is served, the payment
//! KEM record published last, and what a refusal names. The two reads themselves are [`super::tax_read`] (PQZ) and
//! [`super::zether_tax_read`]. UNAUDITED.
use crate::line::{view_at, At};
use crate::op::unhex;
use crate::SdkError;
use alloy::primitives::{Address, B256};
use scaas_rpc::evm::EvmPool;
use scaas_rpc::pool::{BlockChoice, ReadError};
use scaas_rpc::{Policy, Purpose};
use scaas_ua::facade::tax_read::Served;
use scaas_ua::tax::TaxRefusal;
use serde::{Deserialize, Serialize};

mod abi {
    alloy::sol! {
        struct KemKey { uint8 scheme; bytes mlkemEk; bytes32 x25519; }
        function paymentKemLatest(bytes32 ua, uint8 family) external view returns (uint64);
        function paymentKemCount(bytes32 ua, uint8 family) external view returns (uint256);
        function paymentKemAt(bytes32 ua, uint8 family, uint64 version) external view returns (KemKey kem, bytes32 kemPkHash, bytes sig);
    }
}
use abi::*;

/// How a kept read was served.
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
pub(super) enum ServedBy {
    NamedOrDefault,
    Agreed { asked: u32, agreed: u32 },
}

impl From<ServedBy> for Served {
    fn from(s: ServedBy) -> Self {
        match s {
            ServedBy::NamedOrDefault => Served::NamedOrDefault,
            ServedBy::Agreed { asked, agreed } => Served::Agreed { asked, agreed },
        }
    }
}

/// `f`'s answer of one block behind the head under the serving rule, and how it was served: the agreement of three nodes or
/// more may include discovered ones; anything less is one node the user or the wallet named, which the pool's rule for a read
/// that feeds a decryption already says. `Tax(ReadUnverified)`: no node the rule admits gave the whole of it; nothing is taken
/// from a second node to complete it, and an agreement asked of fewer than three nodes is refused before any read.
pub(super) async fn serve<T, F, Fut>(
    pool: &EvmPool,
    majority: bool,
    f: F,
) -> Result<(T, ServedBy), SdkError>
where
    T: Clone + PartialEq,
    F: Fn(At) -> Fut,
    Fut: std::future::Future<Output = Result<T, ReadError>>,
{
    let block = BlockChoice::Depth(1);
    let nodes = pool.list().endpoints().len();
    let count = |n: usize| u32::try_from(n).map_err(|_| SdkError::Internal);
    if majority && nodes < 3 {
        return Err(TaxRefusal::ReadUnverified.into());
    }
    if nodes >= 3 && (majority || pool.pool().policy() == Policy::StrictMajority) {
        let a = pool
            .read_at_block_agreed(block, Purpose::Plain, f)
            .await
            .map_err(|_| TaxRefusal::ReadUnverified)?;
        let agreed = count(a.members.len())?;
        let asked = count(nodes)?;
        return Ok((a.value, ServedBy::Agreed { asked, agreed }));
    }
    let a = pool
        .read_at_block(block, Purpose::FeedsDecryption, f)
        .await
        .map_err(|_| TaxRefusal::ReadUnverified)?;
    Ok((a.value, ServedBy::NamedOrDefault))
}

/// A KEM key's bytes out of the parts a view answers.
pub(super) fn kem_pk(scheme: u8, mlkem_ek: &[u8], x25519: &B256) -> Vec<u8> {
    [&[scheme][..], mlkem_ek, x25519.as_slice()].concat()
}

/// A payment KEM record as the registry's views answer it.
pub(super) struct LatestKem {
    pub version: u64,
    pub kem_pk: Vec<u8>,
    /// the registry's hash of the key
    pub kem_pk_hash: [u8; 32],
    /// the stored signature of the record
    pub sig: Vec<u8>,
}

/// `ua`'s payment KEM record of `family` published last; `None`: none published.
pub(super) async fn latest_kem(
    pool: &EvmPool,
    at: &At,
    reg: Address,
    ua: [u8; 32],
    family: u8,
) -> Result<Option<LatestKem>, ReadError> {
    let ua = B256::from(ua);
    let count = view_at(pool, at, reg, paymentKemCountCall { ua, family }).await?;
    if count.is_zero() {
        return Ok(None);
    }
    let version = view_at(pool, at, reg, paymentKemLatestCall { ua, family }).await?;
    let c = paymentKemAtCall {
        ua,
        family,
        version,
    };
    let k = view_at(pool, at, reg, c).await?;
    Ok(Some(LatestKem {
        version,
        kem_pk: kem_pk(k.kem.scheme, &k.kem.mlkemEk, &k.kem.x25519),
        kem_pk_hash: k.kemPkHash.0,
        sig: k.sig.to_vec(),
    }))
}

/// `s` as bytes, empty where a record holds none.
pub(super) fn bytes(s: &str) -> Result<Vec<u8>, SdkError> {
    if s.is_empty() {
        return Ok(vec![]);
    }
    unhex(s)
}

/// `t` as JSON, in a buffer cleared on drop and never regrown (a grown one leaves its earlier part uncleared on the
/// heap): a record's plaintext and a command that carries it.
pub(crate) fn json_bytes<T: serde::Serialize>(
    t: &T,
) -> Result<zeroize::Zeroizing<Vec<u8>>, SdkError> {
    struct Len(usize);
    impl std::io::Write for Len {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            self.0 += b.len();
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut n = Len(0);
    serde_json::to_writer(&mut n, t).map_err(|_| SdkError::Internal)?;
    let mut b = zeroize::Zeroizing::new(Vec::with_capacity(n.0));
    serde_json::to_writer(&mut *b, t).map_err(|_| SdkError::Internal)?;
    Ok(b)
}
