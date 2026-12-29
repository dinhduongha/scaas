// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The link proof store (VS-0027), an option of a signer: the arguments and the proof of each pool link it answered valid, by the
//! token, the state key of the link's record and the proof's hash. A copy held apart from the records, of public data only, and a
//! promise of nothing: a fault of it changes no verdict. UNAUDITED.

use std::path::Path;

use alloy::primitives::{keccak256, Address, B256};
use alloy::sol_types::SolValue;

use crate::abi::PqzPoolLinkProofWire;
use crate::lean::Request;
use crate::records::{int, Db};
use crate::{Plan, Pool};

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS links (token BLOB NOT NULL, link BLOB NOT NULL, proof BLOB NOT NULL, ends INTEGER NOT NULL,
    item BLOB NOT NULL, PRIMARY KEY (token, link, proof)) STRICT;
";

pub(crate) struct Links {
    db: Db,
    /// the most bytes of all items together
    bytes: u64,
    /// an item's age, 0 for no end
    secs: u64,
}

impl Links {
    /// The items stand in a table of their own in the record store's file, which all endpoints of the signer share.
    pub fn open(path: &Path, bytes: u64, secs: u64) -> Self {
        Self {
            db: Db::open(path, SCHEMA),
            bytes,
            secs,
        }
    }

    /// Keeps the item of `r`, a link answered valid at `now`, where it fits; another entry has none.
    pub async fn keep(&self, r: &Request, now: u64) -> anyhow::Result<()> {
        let Plan::Pool(Pool::Link((l, link))) = &r.op.plan else {
            return Ok(());
        };
        // `PqzPoolDigestLib.nfKey`
        let key = keccak256(l.nullifier.abi_encode());
        let item = PqzPoolLinkProofWire {
            chainId: r.chain_id,
            token: r.token,
            l: l.clone(),
            link: link.clone(),
            proof: r.proof.clone(),
        }
        .abi_encode();
        // an item without an end has no time in it
        let ends = match self.secs {
            0 => u64::MAX,
            secs => now.saturating_add(secs),
        };
        self.expire(now).await?;
        // the room is counted by the statement that inserts: two endpoints never both take the last of it
        sqlx::query(
            "INSERT INTO links (token, link, proof, ends, item) SELECT ?, ?, ?, ?, ?
             WHERE (SELECT coalesce(sum(length(item)), 0) FROM links) + ? <= ? ON CONFLICT DO NOTHING",
        )
        .bind(r.token.as_slice())
        .bind(key.as_slice())
        .bind(keccak256(&r.proof).as_slice())
        .bind(int(ends))
        .bind(&item)
        .bind(int(item.len() as u64))
        .bind(int(self.bytes))
        .execute(self.db.get().await?)
        .await?;
        Ok(())
    }

    pub async fn get(
        &self,
        token: &Address,
        link: &B256,
        proof: &B256,
        now: u64,
    ) -> anyhow::Result<Option<Vec<u8>>> {
        let item = sqlx::query_scalar(
            "SELECT item FROM links WHERE token = ? AND link = ? AND proof = ? AND ends > ?",
        )
        .bind(token.as_slice())
        .bind(link.as_slice())
        .bind(proof.as_slice())
        .bind(int(now));
        Ok(item.fetch_optional(self.db.get().await?).await?)
    }

    /// Deletes every item at or past its end.
    pub async fn expire(&self, now: u64) -> anyhow::Result<()> {
        sqlx::query("DELETE FROM links WHERE ends <= ?")
            .bind(int(now))
            .execute(self.db.get().await?)
            .await?;
        Ok(())
    }
}
