// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The kept proofs of tokens whose transactions may carry the proof's hash alone (`pqzProofCarry` `HASH`; VS-0081): the chain may hold
//! no copy of these, so they are kept before the verdict is signed, a landed one is held for the time the operator states, and one that
//! was not kept is taken again once its hash stands in state. None is ever promised, and a full store stops no token. UNAUDITED.

use std::future::Future;
use std::pin::Pin;
use std::time::Duration;

use alloy::primitives::{keccak256, Address, B256, U256};
use alloy::sol_types::SolValue;
use pqz_ffi::stmt;
use scaas_rpc::pool::BlockChoice;
use scaas_rpc::verify::{read_result, PqzOutcome};
use sqlx::SqliteConnection;

use crate::abi::{IPqzPool, IPqzSecondAuditor, IPqzToken, PqzPoolDigest};
use crate::checks::{node_fault, proof_fits, store_fault};
use crate::kept::{Item, Kept};
use crate::lean::{not_served, Held, Request};
use crate::records::int;
use crate::{agree_at, chain_refusal, read_at, refuse, At, Block, Config, Pass, Plan, Pool};
use crate::{Refusal, Service};

/// Beside the tables of `kept.rs`, in the same file. `held_proofs`: `until` when its verdict ends; `landed` when its hash was first
/// seen in state; `gone`: its verdict ended and a final block after that does not name it; `asked` when state was last read for it.
/// `held_answers`: which requests were answered over which proof. `held_tries`: the proofs handed over that did not verify.
macro_rules! held_schema {
    () => {
        "
CREATE TABLE IF NOT EXISTS held_proofs (n INTEGER PRIMARY KEY, id BLOB NOT NULL UNIQUE, token BLOB NOT NULL, size INTEGER NOT NULL,
    until INTEGER NOT NULL, landed INTEGER, gone INTEGER NOT NULL DEFAULT 0, asked INTEGER NOT NULL DEFAULT 0, record BLOB NOT NULL,
    item BLOB NOT NULL) STRICT;
CREATE INDEX IF NOT EXISTS held_sizes ON held_proofs (token, landed, gone, size);
CREATE INDEX IF NOT EXISTS held_asked ON held_proofs (asked, n) WHERE landed IS NULL AND gone = 0;
CREATE TABLE IF NOT EXISTS held_answers (id BLOB NOT NULL, request BLOB NOT NULL, ends INTEGER NOT NULL, PRIMARY KEY (id, request)) STRICT;
CREATE TABLE IF NOT EXISTS held_tries (id BLOB PRIMARY KEY, since INTEGER NOT NULL, tries INTEGER NOT NULL) STRICT;
"
    };
}
pub(crate) use held_schema;

/// How many unlanded items one pass reads state for, and how long it leaves each alone after.
const AT_ONCE: i64 = 32;
const AGAIN: i64 = 60;
/// How many handed-over proofs of one landed hash may fail their check in an hour.
const TRIES: i64 = 4;
const HOUR: u64 = 3_600;
/// How many requests over one proof are looked up.
const ANSWERS: i64 = 16;
/// How many tokens, the fullest first, one report names.
const REPORTED: i64 = 16;

/// The bounds of these proofs within `keep_proofs_bytes`, and the time stated.
#[derive(Default)]
pub(crate) struct Hold {
    secs: u64,
    unlanded: u64,
    token: u64,
}

impl Hold {
    pub fn of(cfg: &Config) -> Self {
        let of = |share: f64| (cfg.keep_proofs_bytes as f64 * share) as u64;
        Self {
            secs: cfg.keep_proofs_secs,
            unlanded: of(cfg.keep_proofs_unlanded_share),
            token: of(cfg.keep_proofs_token_share),
        }
    }
}

// ------------------------------------------------------------------ the record that names a proof

/// The record of state that holds the hash of a landed proof (CTR-PQZ-0083), by what its view takes.
#[derive(Clone, Debug)]
pub(crate) enum StateRecord {
    Debit(B256, u64),
    Deposit(u64),
    Nullifier(PqzPoolDigest),
    StepA(PqzPoolDigest),
    StepASecond(PqzPoolDigest),
    Link(PqzPoolDigest),
}

impl StateRecord {
    /// Of the operation `r` asks for, its sender and counter as its statement states them; none for a disclosure.
    pub fn of(r: &Request) -> Option<Self> {
        Some(match &r.op.plan {
            Plan::Disclose(_) | Plan::DiscloseSecond(_) => return None,
            Plan::Pool(p) => match p {
                Pool::Hidden(_) => Self::debit(&r.statement)?,
                Pool::NoteIn((n,)) => Self::Deposit(n.depositNo),
                Pool::Withdraw((w,)) => Self::Nullifier(w.nullifier.clone()),
                Pool::StepA((w,)) => Self::Nullifier(w.nullifier.clone()),
                Pool::StepASecond((w, _)) => Self::Nullifier(w.nullifier.clone()),
                Pool::WithdrawHidden((w, _)) => Self::Nullifier(w.nullifier.clone()),
                Pool::WithdrawHiddenSecond((w, ..)) => Self::Nullifier(w.nullifier.clone()),
                Pool::Ragequit((r, _)) => Self::Nullifier(r.nullifier.clone()),
                // the payout's own hash is on the record of the step before it
                Pool::StepB((b, _)) => Self::StepA(b.nullifier.clone()),
                Pool::PayWithTax((b, _)) => Self::StepA(b.nullifier.clone()),
                Pool::StepBSecond((b, ..)) => Self::StepASecond(b.nullifier.clone()),
                Pool::PayWithTaxSecond((b, _)) => Self::StepASecond(b.nullifier.clone()),
                Pool::Link((l, _)) => Self::Link(l.nullifier.clone()),
            },
            _ => Self::debit(&r.statement)?,
        })
    }

    fn debit(st: &[u8]) -> Option<Self> {
        let word = |i: usize| st.get(32 * i..32 * (i + 1));
        let counter = U256::from_be_slice(word(stmt::H_SEND_COUNTER)?);
        let from = B256::from_slice(word(stmt::H_FROM)?);
        Some(Self::Debit(from, counter.try_into().ok()?))
    }

    /// The key a reader asks by: the hash of the words its view takes, a deposit's number as it is.
    pub fn key(&self) -> B256 {
        match self {
            Self::Debit(ua, counter) => keccak256((*ua, *counter).abi_encode()),
            Self::Deposit(n) => U256::from(*n).into(),
            // `PqzPoolDigestLib.nfKey`
            Self::Nullifier(nf) | Self::StepA(nf) | Self::StepASecond(nf) | Self::Link(nf) => {
                keccak256(nf.abi_encode())
            }
        }
    }

    /// The form's number and its two words, as the store holds it.
    fn stored(&self) -> Vec<u8> {
        let (form, a, b) = match self {
            Self::Debit(ua, counter) => (0, (*ua).into(), U256::from(*counter)),
            Self::Deposit(n) => (1, U256::from(*n), U256::ZERO),
            Self::Nullifier(nf) => (2, nf.w0, nf.w1),
            Self::StepA(nf) => (3, nf.w0, nf.w1),
            Self::StepASecond(nf) => (4, nf.w0, nf.w1),
            Self::Link(nf) => (5, nf.w0, nf.w1),
        };
        [&[form], &a.to_be_bytes::<32>()[..], &b.to_be_bytes::<32>()].concat()
    }

    fn read(b: &[u8]) -> Option<Self> {
        let b: &[u8; 65] = b.try_into().ok()?;
        let word = |at: usize| U256::from_be_slice(&b[at..at + 32]);
        let nf = PqzPoolDigest {
            w0: word(1),
            w1: word(33),
        };
        Some(match b[0] {
            0 => Self::Debit(nf.w0.into(), nf.w1.try_into().ok()?),
            1 => Self::Deposit(nf.w0.try_into().ok()?),
            2 => Self::Nullifier(nf),
            3 => Self::StepA(nf),
            4 => Self::StepASecond(nf),
            5 => Self::Link(nf),
            _ => return None,
        })
    }

    /// The hash `token`'s record holds at `at`, zero where nothing landed.
    async fn hash(&self, at: At<'_>, token: Address) -> Result<B256, Refusal> {
        let hash = match self.clone() {
            Self::Debit(ua, counter) => {
                let c = IPqzToken::pqzDebitRecordCall { ua, counter };
                let r = read_at(at, token, c).await;
                r.map(|r| r.proofHash)
            }
            Self::Deposit(n) => {
                let r = read_at(at, token, IPqzPool::poolDepositCall { n }).await;
                r.map(|r| r.proofHash)
            }
            Self::Nullifier(nf) => {
                let r = read_at(at, token, IPqzPool::poolNullifierCall { nf }).await;
                r.map(|r| r.proofHash)
            }
            Self::StepA(nf) => {
                let r = read_at(at, token, IPqzPool::poolStepACall { nf }).await;
                r.map(|r| r.proofHash)
            }
            Self::StepASecond(nullifier) => {
                let c = IPqzSecondAuditor::poolStepASecondAuditorCall { nullifier };
                let r = read_at(at, token, c).await;
                r.map(|r| r.stepA.proofHash)
            }
            Self::Link(nf) => {
                let r = read_at(at, token, IPqzPool::poolLinkCall { nf }).await;
                r.map(|r| r.proofHash)
            }
        };
        match hash {
            Err(e) if e.revert.as_ref().is_some_and(|d| unknown_debit(d)) => Ok(B256::ZERO),
            r => r,
        }
    }
}

/// The one revert that says no record stands; any other is the node's failure, and says nothing.
fn unknown_debit(revert: &[u8]) -> bool {
    revert.starts_with(&keccak256("DebitRecordUnknown(bytes32,uint64)")[..4])
}

// ------------------------------------------------------------------ the store

/// What goes out to make room: these rows, and so many bytes of the proofs the chain carries.
struct Room {
    rows: Vec<i64>,
    plain: i64,
}

/// Why an item is in the store.
enum As<'a> {
    /// this request was answered over it, until the later of its ends; its verdict ends then
    Answered {
        request: &'a B256,
        until: u64,
        ends: u64,
    },
    /// its hash stands in state
    Landed,
}

/// An item whose place in state is to be read.
struct Due {
    n: i64,
    token: Address,
    record: StateRecord,
    until: i64,
    hash: B256,
}

/// The columns of a [`Due`]: `n`, `token`, `record`, `until`, `id`.
type Row = (i64, Vec<u8>, Vec<u8>, i64, Vec<u8>);

impl Kept {
    /// Keeps `p` of `token`, `None` a store that keeps none. In one transaction that begins with a write: what is there already stays
    /// as it is; else the room for it is made, or nothing is dropped and it is not kept.
    async fn hold(&self, p: &Item, token: &Address, why: As<'_>, now: u64) -> anyhow::Result<Held> {
        let Some(bound) = self.proofs else {
            return Ok(Held::OFF);
        };
        let mut tx = self.db.get().await?.begin().await?;
        let (until, landed) = match why {
            As::Answered {
                request,
                until,
                ends,
            } => {
                let q = "INSERT INTO held_answers (id, request, ends) VALUES (?, ?, ?)
                    ON CONFLICT DO UPDATE SET ends = max(ends, excluded.ends)";
                let q = sqlx::query(q).bind(&p.id).bind(&request[..]);
                q.bind(int(ends)).execute(&mut *tx).await?;
                (int(until), None)
            }
            As::Landed => (0, Some(int(now))),
        };
        let q = "UPDATE held_proofs SET until = max(until, ?), gone = 0, landed = coalesce(landed, ?) WHERE id = ?";
        let q = sqlx::query(q).bind(until).bind(landed).bind(&p.id);
        if q.execute(&mut *tx).await?.rows_affected() > 0 {
            tx.commit().await?;
            return Ok(Held::Yes);
        }
        let room = self.room(&mut tx, p.item.len(), token, landed.is_none(), bound, now);
        let Some(room) = room.await? else {
            tx.commit().await?;
            return Ok(Held::FULL);
        };
        for n in room.rows {
            let q = sqlx::query("DELETE FROM held_proofs WHERE n = ?");
            q.bind(n).execute(&mut *tx).await?;
        }
        if room.plain > 0 {
            let q = "DELETE FROM kept_proofs WHERE at < (SELECT at FROM kept_proofs ORDER BY at LIMIT 1) + ?";
            let q = sqlx::query(q).bind(room.plain);
            q.execute(&mut *tx).await?;
        }
        let q = "INSERT INTO held_proofs (id, token, size, until, landed, record, item) VALUES (?, ?, ?, ?, ?, ?, ?)";
        let q = sqlx::query(q).bind(&p.id).bind(&token[..]);
        let q = q.bind(int(p.item.len() as u64)).bind(until).bind(landed);
        let q = q.bind(p.record.stored()).bind(&p.item);
        q.execute(&mut *tx).await?;
        tx.commit().await?;
        Ok(Held::Yes)
    }

    /// Room for `size` bytes more of `token` within each share and the whole bound; `None`: not without dropping one that is held. It is
    /// taken of what is gone, then of the proofs the chain carries, then of those landed longer ago than the time stated, the oldest of
    /// each first. With no time stated none is held.
    async fn room(
        &self,
        c: &mut SqliteConnection,
        size: usize,
        token: &Address,
        unlanded: bool,
        bound: u64,
        now: u64,
    ) -> anyhow::Result<Option<Room>> {
        let size = int(size as u64);
        let q =
            "SELECT coalesce(sum(size), 0), coalesce(sum(size) FILTER (WHERE landed IS NULL), 0),
            coalesce(sum(size) FILTER (WHERE token = ?), 0),
            coalesce((SELECT at + length(item) FROM kept_proofs ORDER BY at DESC LIMIT 1), 0)
                - coalesce((SELECT at FROM kept_proofs ORDER BY at LIMIT 1), 0) FROM held_proofs";
        let q = sqlx::query_as(q).bind(&token[..]);
        let (all, waiting, own, plain): (i64, i64, i64, i64) = q.fetch_one(&mut *c).await?;
        let over = |held: i64, share: u64| held.saturating_add(size).saturating_sub(int(share));
        // what is over each share, as the rows go out
        let mut total = over(all.saturating_add(plain), bound);
        let mut tokens = over(own, self.hold.token);
        let mut wait = if unlanded {
            over(waiting, self.hold.unlanded)
        } else {
            0
        };
        let mut room = Room {
            rows: vec![],
            plain: 0,
        };
        if total.max(tokens).max(wait) <= 0 {
            return Ok(Some(room));
        }
        let secs = int(self.hold.secs);
        let q = "SELECT n, size, landed IS NULL, token = ? FROM held_proofs
            WHERE ? = 0 OR gone = 1 OR landed <= ? ORDER BY landed IS NOT NULL, n";
        let q = sqlx::query_as(q).bind(&token[..]).bind(secs);
        let q = q.bind(int(now).saturating_sub(secs));
        let free: Vec<(i64, i64, bool, bool)> = q.fetch_all(&mut *c).await?;
        let landed = free.iter().position(|r| !r.2).unwrap_or(free.len());
        let (first, last) = free.split_at(landed);
        for rows in [first, last] {
            for (n, size, waits, mine) in rows {
                if total > 0 || (*mine && tokens > 0) || (*waits && wait > 0) {
                    room.rows.push(*n);
                    total -= size;
                    tokens -= if *mine { *size } else { 0 };
                    wait -= if *waits { *size } else { 0 };
                }
            }
            if room.plain == 0 && total > 0 {
                room.plain = total.min(plain);
                total -= room.plain;
            }
        }
        Ok((total.max(tokens).max(wait) <= 0).then_some(room))
    }

    /// Whether a landed item would be kept.
    async fn has_room(&self, p: &Item, token: &Address, now: u64) -> anyhow::Result<bool> {
        let Some(bound) = self.proofs else {
            return Ok(false);
        };
        let mut c = self.db.get().await?.acquire().await?;
        let room = self.room(&mut c, p.item.len(), token, false, bound, now);
        Ok(room.await?.is_some())
    }

    /// The next unlanded items to read state for, those asked longest ago first, noted as asked before they are.
    async fn waiting(&self, now: u64) -> anyhow::Result<Vec<Due>> {
        let q = "UPDATE held_proofs SET asked = ? WHERE n IN (SELECT n FROM held_proofs
            WHERE landed IS NULL AND gone = 0 AND asked <= ? ORDER BY asked, n LIMIT ?) RETURNING n, token, record, until, id";
        let q = sqlx::query_as(q).bind(int(now));
        let q = q.bind(int(now).saturating_sub(AGAIN)).bind(AT_ONCE);
        let rows: Vec<Row> = q.fetch_all(self.db.get().await?).await?;
        let due = |(n, token, record, until, id): Row| {
            Some(Due {
                n,
                token: Address::try_from(&token[..]).ok()?,
                record: StateRecord::read(&record)?,
                until,
                hash: B256::try_from(id.get(52..84)?).ok()?,
            })
        };
        Ok(rows.into_iter().filter_map(due).collect())
    }

    /// Notes what state says of `d` at a block of time `time`: landed, seen at `now`; or, its verdict ended before that block, gone.
    async fn note(&self, d: &Due, landed: bool, time: u64, now: u64) -> anyhow::Result<()> {
        let db = self.db.get().await?;
        if landed {
            let q = "UPDATE held_proofs SET landed = ? WHERE n = ? AND landed IS NULL";
            sqlx::query(q).bind(int(now)).bind(d.n).execute(db).await?;
        } else if int(time) > d.until {
            // unless it was answered over again meanwhile
            let q = "UPDATE held_proofs SET gone = 1 WHERE n = ? AND until = ? AND landed IS NULL";
            sqlx::query(q).bind(d.n).bind(d.until).execute(db).await?;
        }
        Ok(())
    }

    /// Notes that the item `id` landed; `false`: it is not there.
    async fn landed(&self, id: &[u8], now: u64) -> anyhow::Result<bool> {
        let q = "UPDATE held_proofs SET landed = coalesce(landed, ?), gone = 0 WHERE id = ?";
        let q = sqlx::query(q).bind(int(now)).bind(id);
        let done = q.execute(self.db.get().await?).await?;
        Ok(done.rows_affected() > 0)
    }

    /// The requests answered over the proof `id`, `first` before the others, then the latest.
    async fn answered(&self, id: &[u8], first: &B256) -> anyhow::Result<Vec<B256>> {
        let q = "SELECT request FROM held_answers WHERE id = ? ORDER BY request = ? DESC, ends DESC LIMIT ?";
        let q = sqlx::query_scalar(q)
            .bind(id)
            .bind(&first[..])
            .bind(ANSWERS);
        let rows: Vec<Vec<u8>> = q.fetch_all(self.db.get().await?).await?;
        let rows = rows.iter().map(|r| Ok(B256::try_from(&r[..])?));
        rows.collect()
    }

    /// Takes one of the hour's tries for the proof `id`, in one statement; `false`: none is left.
    async fn try_one(&self, id: &[u8], now: u64) -> anyhow::Result<bool> {
        let q = "INSERT INTO held_tries (id, since, tries) VALUES (?1, ?2, 1) ON CONFLICT DO UPDATE SET
            tries = CASE WHEN since <= ?3 THEN 1 ELSE tries + 1 END, since = CASE WHEN since <= ?3 THEN ?2 ELSE since END
            WHERE since <= ?3 OR tries < ?4";
        let q = sqlx::query(q).bind(id).bind(int(now));
        let q = q.bind(int(now).saturating_sub(int(HOUR))).bind(TRIES);
        let done = q.execute(self.db.get().await?).await?;
        Ok(done.rows_affected() > 0)
    }

    /// Gives back a try that was no failed one.
    async fn untry(&self, id: &[u8]) -> anyhow::Result<()> {
        let q = "UPDATE held_tries SET tries = tries - 1 WHERE id = ? AND tries > 0";
        let q = sqlx::query(q).bind(id);
        q.execute(self.db.get().await?).await?;
        Ok(())
    }

    /// Deletes the answers whose records are past their retention `keep`, and the tries of the hours before.
    pub async fn forget(&self, now: u64, keep: u64) -> anyhow::Result<()> {
        let db = self.db.get().await?;
        let q = sqlx::query("DELETE FROM held_answers WHERE ends <= ?");
        let q = q.bind(int(now).saturating_sub(int(keep)));
        q.execute(db).await?;
        let q = sqlx::query("DELETE FROM held_tries WHERE since <= ?");
        let q = q.bind(int(now).saturating_sub(int(HOUR)));
        q.execute(db).await?;
        Ok(())
    }

    /// The bytes kept and their shares: all proofs, those not landed, each token's.
    async fn usage(&self) -> anyhow::Result<Vec<ShareUse>> {
        let Some(bound) = self.proofs else {
            return Ok(vec![]);
        };
        let db = self.db.get().await?;
        let q = "SELECT coalesce(sum(size), 0) + (SELECT coalesce(sum(length(item)), 0) FROM kept_proofs),
            coalesce(sum(size) FILTER (WHERE landed IS NULL), 0) FROM held_proofs";
        let (all, waiting): (i64, i64) = sqlx::query_as(q).fetch_one(db).await?;
        let of = |what: String, bytes: i64, share| ShareUse {
            what,
            bytes: bytes.try_into().unwrap_or(0),
            share,
        };
        let mut uses = vec![
            of("all kept proofs".into(), all, bound),
            of("unlanded".into(), waiting, self.hold.unlanded),
        ];
        let q = "SELECT token, sum(size) FROM held_proofs GROUP BY token ORDER BY sum(size) DESC LIMIT ?";
        let q = sqlx::query_as(q).bind(REPORTED);
        let tokens: Vec<(Vec<u8>, i64)> = q.fetch_all(db).await?;
        for (token, bytes) in tokens {
            let token = Address::try_from(&token[..])?;
            uses.push(of(format!("token {token}"), bytes, self.hold.token));
        }
        Ok(uses)
    }
}

/// How full one share is.
#[derive(Debug, PartialEq)]
pub struct ShareUse {
    pub what: String,
    pub bytes: u64,
    pub share: u64,
}

impl ShareUse {
    /// From 80 % on an operator acts: a full share means verdicts whose proof is not kept.
    pub fn nearly_full(&self) -> bool {
        u128::from(self.bytes) * 5 >= u128::from(self.share) * 4
    }
}

// ------------------------------------------------------------------ the reads

type Passing<'a, T> = Pin<Box<dyn Future<Output = Result<T, Refusal>> + Send + 'a>>;

/// The hash each of these records holds, and the block's time.
struct Landed<'a>(&'a [(Address, &'a StateRecord)]);

impl Pass for Landed<'_> {
    type Out = (Vec<B256>, u64);
    fn run<'a>(&'a self, at: At<'a>) -> Passing<'a, Self::Out> {
        Box::pin(async move {
            let mut hashes = vec![];
            for (token, record) in self.0 {
                hashes.push(record.hash(at, *token).await.map_err(node_fault)?);
            }
            let time = at.chain.time(at.node, at.block).await;
            let time = time.map_err(|e| chain_refusal("eth_getBlock", e))?;
            Ok((hashes, time))
        })
    }
}

/// The one read before a handed-over proof is looked at: the hash its record holds.
struct Named<'a>(Address, &'a StateRecord);

impl Pass for Named<'_> {
    type Out = B256;
    fn run<'a>(&'a self, at: At<'a>) -> Passing<'a, B256> {
        Box::pin(async move { self.1.hash(at, self.0).await.map_err(node_fault) })
    }
}

/// Whether the token is one this service keeps landed proofs of: of a configured release, in its charge, its transactions may carry the
/// hash alone.
struct Ours<'a>(&'a Service, Address);

impl Pass for Ours<'_> {
    type Out = ();
    fn run<'a>(&'a self, at: At<'a>) -> Passing<'a, ()> {
        Box::pin(async move { self.0.in_charge(at, self.1).await.map_err(node_fault) })
    }
}

/// The statement of a request's arguments, as the token's view builds it at that block; the proof system it is under.
struct Rebuilt<'a>(&'a Service, &'a Request);

impl Pass for Rebuilt<'_> {
    type Out = B256;
    fn run<'a>(&'a self, at: At<'a>) -> Passing<'a, B256> {
        let of = async move {
            let t = self.0.released(at, self.1).await?;
            self.0.rebuilt(at, self.1, &t).await?;
            Ok(t.psid)
        };
        Box::pin(async move { of.await.map_err(node_fault) })
    }
}

impl Service {
    /// Keeps the proof of `r`, which passed its check, before the verdict over it is signed. A store that fails is no verdict.
    pub(crate) async fn hold(&self, r: &Request) -> Result<Held, Refusal> {
        let Some(p) = Item::of(r) else {
            return Ok(Held::OFF);
        };
        let why = As::Answered {
            request: &r.id,
            until: r.verdict_valid_until,
            ends: r.verdict_valid_until.max(r.expires_at),
        };
        let now = (self.clock)();
        let held = self.kept.hold(&p, &r.token, why, now).await;
        held.map_err(store_fault)
    }

    /// What the operator states it keeps (VS-0081 point 2): whether, and the shortest time of a landed proof in seconds, 0: none stated.
    pub fn keeping(&self) -> (bool, u64) {
        (self.kept.proofs.is_some(), self.kept.hold.secs)
    }

    /// `pass` at the block `choice` names and that block's number: of one node, the next where it does not answer, or agreed.
    async fn read_final<P: Pass>(
        &self,
        pass: &P,
        choice: BlockChoice,
    ) -> Result<(P::Out, u64), Refusal> {
        if let Some(pool) = &self.strict {
            return agree_at(&*self.chain, pool, self.registry, pass, choice, None).await;
        }
        let mut last = refuse("RPC_UNAVAILABLE", "no RPC endpoint");
        for node in 0..self.chain.nodes() {
            let block = async {
                let n = match choice {
                    BlockChoice::Number(n) => n,
                    _ => self.chain.finalized(node).await?,
                };
                Ok((n, self.chain.header(node, n).await?))
            };
            let r = match block.await {
                Ok((n, hash)) => {
                    let at = At {
                        node,
                        block: Block::Hash(hash),
                        chain: &*self.chain,
                        reads_only: false,
                    };
                    pass.run(at).await.map(|out| (out, n))
                }
                Err(e) => Err(chain_refusal("eth_getBlock", e)),
            };
            match r {
                Err(e) if e.error == "RPC_UNAVAILABLE" => last = e,
                r => return r,
            }
        }
        Err(last)
    }

    /// Reads state for some of the items not known to have landed, at one final block, and notes what it says. With no time stated none
    /// is held, and nothing is read.
    pub async fn landings(&self) -> anyhow::Result<()> {
        if self.kept.proofs.is_none() || self.kept.hold.secs == 0 {
            return Ok(());
        }
        let now = (self.clock)();
        let due = self.kept.waiting(now).await?;
        if due.is_empty() {
            return Ok(());
        }
        let of: Vec<_> = due.iter().map(|d| (d.token, &d.record)).collect();
        let read = self.read_final(&Landed(&of), BlockChoice::Finalized).await;
        let ((hashes, time), _) =
            read.map_err(|e| anyhow::anyhow!("no final block: {}: {}", e.error, e.detail))?;
        for (d, hash) in due.iter().zip(hashes) {
            self.kept.note(d, hash == d.hash, time, now).await?;
        }
        Ok(())
    }

    /// The bytes of the kept proofs against their shares.
    pub async fn usage(&self) -> anyhow::Result<Vec<ShareUse>> {
        self.kept.usage().await
    }

    /// The loop of the kept proofs: [`Service::landings`], and each hour how full the shares are, to the log.
    pub async fn keep_proofs(&self, pause: Duration) {
        let mut reported = None;
        loop {
            if let Err(e) = self.landings().await {
                tracing::warn!("the kept proofs: {e:#}");
            }
            let hour = (self.clock)() / HOUR;
            if reported != Some(hour) {
                reported = Some(hour);
                match self.usage().await {
                    Ok(uses) => uses.iter().for_each(report),
                    Err(e) => tracing::warn!("the kept proofs: {e:#}"),
                }
            }
            tokio::time::sleep(pause).await;
        }
    }

    async fn in_charge(&self, at: At<'_>, token: Address) -> Result<(), Refusal> {
        let t = self.token(at, token).await?;
        let c = IPqzToken::pqzVerifyConfigCall {};
        let verifier = self.read(at, t.at, c).await?.verifier;
        if verifier != self.ua && self.member.as_ref().is_none_or(|m| m.ua != verifier) {
            let what = format!("{token}: verifier {verifier}");
            return Err(refuse("NOT_THIS_VERIFIER", what));
        }
        if !self.carries_hash(at, &t).await? {
            let what = "the token's transactions carry their proofs";
            return Err(refuse("PROOF_ON_CHAIN", what));
        }
        Ok(())
    }

    /// The second hand-over (VS-0081): a proof that landed and is not kept, with the request it was sent in, whose authentication says
    /// nothing here; `block`: one before its landing, for a signer that holds no record of the request. Only a preimage of the hash in
    /// state is taken, and only with the arguments it is a proof of: those this signer checked it against, or else those whose statement,
    /// rebuilt at `block`, it verifies.
    pub async fn hand_over(&self, r: &Request, block: Option<u64>) -> Result<Held, Refusal> {
        if self.kept.proofs.is_none() {
            return Ok(Held::OFF);
        }
        if r.chain_id != U256::from(self.chain_id) {
            let what = format!("chain {}, not {}", r.chain_id, self.chain_id);
            return Err(refuse("CHAIN_MISMATCH", what));
        }
        self.shaped(r)?;
        proof_fits(r, B256::from_slice(&r.statement[32..64]))?;
        let p = Item::of(r).ok_or_else(|| not_served(r.op.entry))?;
        let hash = keccak256(&r.proof);
        let named = Named(r.token, &p.record);
        let (landed, _) = self.read_final(&named, BlockChoice::Finalized).await?;
        if landed != hash {
            let what = "the record of state at the final block does not hold this proof's hash";
            return Err(refuse("PROOF_NOT_LANDED", what));
        }
        let now = (self.clock)();
        if self.kept.landed(&p.id, now).await.map_err(store_fault)? {
            return Ok(Held::Yes);
        }
        let room = self.kept.has_room(&p, &r.token, now).await;
        if !room.map_err(store_fault)? {
            return Ok(Held::FULL);
        }
        let of = self
            .kept
            .answered(&p.id, &r.id)
            .await
            .map_err(store_fault)?;
        let (mut own, mut other) = (false, false);
        for id in of {
            if self.answered_valid(&id, &hash).await? {
                own = id == r.id;
                other = !own;
                break;
            }
        }
        if other {
            let what = "this proof was checked against other arguments here";
            return Err(refuse("PROOF_ARGUMENTS", what));
        }
        if !own {
            self.proven_at(r, block, &p.id, now).await?;
        }
        let held = self.kept.hold(&p, &r.token, As::Landed, now).await;
        held.map_err(store_fault)
    }

    /// Whether the record of `id` is final with a verdict, or a part of one, over a proof of this hash that could land alone.
    async fn answered_valid(&self, id: &B256, hash: &B256) -> Result<bool, Refusal> {
        let record = self.record(id).await?;
        let result = record.and_then(|r| r.result);
        let result = result.and_then(|r| read_result(&r).ok());
        Ok(result.is_some_and(|r| {
            let (PqzOutcome::Verdict { verdict, .. } | PqzOutcome::Part { verdict, .. }) =
                r.outcome
            else {
                return false;
            };
            r.kept.is_some() && verdict.proof_hash == hash.0
        }))
    }

    /// Verifies the landed proof `id` of `r` against the statement its arguments had at `block`. A failed one is a try of the hour's; a
    /// block no node answers for is none.
    async fn proven_at(
        &self,
        r: &Request,
        block: Option<u64>,
        id: &[u8],
        now: u64,
    ) -> Result<(), Refusal> {
        let ours = Ours(self, r.token);
        let ((), head) = self.read_final(&ours, BlockChoice::Finalized).await?;
        let no_block = |what: String| refuse("STATEMENT_BLOCK", what);
        let Some(block) = block else {
            let what = "no record of this request here: name a block before its landing";
            return Err(no_block(what.into()));
        };
        if block > head {
            return Err(no_block(format!("{block}: over the final block {head}")));
        }
        if !self.kept.try_one(id, now).await.map_err(store_fault)? {
            let what = format!("{TRIES} proofs of this hash failed within the hour");
            return Err(refuse("HAND_OVER_LIMITED", what));
        }
        let checked = async {
            let of = Rebuilt(self, r);
            let rebuilt = self.read_final(&of, BlockChoice::Number(block));
            let (psid, _) = rebuilt.await.map_err(|e| match e.error {
                "RPC_UNAVAILABLE" | "RPC_NO_MAJORITY" => no_block(e.detail),
                _ => e,
            })?;
            self.proven(r, psid).await
        };
        let end = checked.await.map(|_| ());
        let failed =
            |e: &Refusal| !["STATEMENT_BLOCK", "VERIFIER_FAULT", "BUSY"].contains(&e.error);
        if !end.as_ref().is_err_and(failed) {
            self.kept.untry(id).await.map_err(store_fault)?;
        }
        end
    }
}

fn report(u: &ShareUse) {
    let (bytes, share) = (u.bytes, u.share);
    if u.nearly_full() {
        tracing::warn!(bytes, share, "{}: 80 % of its share or more", u.what);
    } else {
        tracing::info!(bytes, share, "{}", u.what);
    }
}
