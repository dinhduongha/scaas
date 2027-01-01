//! The one-shot mark of what a subject signed or proved: a nonce, an order's record or a nullifier. `dead` says that the mark is
//! unused, so whoever reads it may sign again; a mark that is used, or that gives no reading, ends the job `consumed`. Every row
//! of [`crate::typed::rows`] has one, or stands in [`NO_MARK`] with its reason.

use crate::abi::{IMtxIds, IToken};
use crate::submit::MetaRef;
use crate::typed::{field_val, word, word_of, Row};
use alloy::dyn_abi::DynSolValue as Val;
use alloy::primitives::{keccak256, Address, Bytes, B256, U256};
use alloy::sol_types::SolCall;
use std::collections::HashMap;

alloy::sol! {
    struct PoolDigest { uint256 w0; uint256 w1; }

    interface IPqzMarks {
        function poolConfig() external view;
        function poolNullifier(PoolDigest nf) external view;
        function poolStepA(PoolDigest nf) external view;
        // the record's ten words: `PqzPoolStepARecord`'s eight, C's UA, the `payId`
        function poolStepASecondAuditor(PoolDigest nullifier) external view returns (bytes32[10] memory);
        function poolLink(PoolDigest nf) external view;
        function poolDeposit(uint64 n) external view;
        function pqzAccount(bytes32 ua, uint64 keyVersion) external view;
    }

    interface IZetherMarks {
        function poolNonce(bytes32 ua) external view;
        function poolDeposit(bytes32 label) external view;
        function poolNullifier(bytes32 nf) external view;
        function poolAspRoots() external view;
        function accountState(bytes32 account) external view;
    }

    interface IRecordMarks {
        function nonceUsed(bytes32 scope, uint64 nonce) external view;
        function topicNonceUsed(bytes32 admin, uint64 nonce) external view;
        function entryNonceUsed(bytes32 topicId, bytes32 author, uint64 nonce) external view;
        function topicOf(bytes32 topicId) external view;
        function writerOf(bytes32 topicId, bytes32 ua) external view;
        function voteOf(bytes32 entryId, bytes32 ua) external view;
        function entryRows(bytes32[] entryIds, bytes32 viewer) external view;
        function itemOf(bytes32 itemId) external view;
    }
}

/// What the read asks of the contract.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Ask {
    Call(Bytes),
    /// `pulled` of the order with this struct hash, its digest in the domain of the contract asked: the DEX's, or a token's, whose
    /// name is read there.
    Order {
        hash: B256,
        dex: bool,
    },
    /// The PQZ token's nonce of its pool's `aspUA`, which the job does not name.
    AspNonce {
        batch: U256,
    },
}

/// Used when word `word` of the answer is above `above`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mark {
    pub at: Address,
    /// The view, as the reports name it.
    pub view: &'static str,
    pub ask: Ask,
    pub word: usize,
    pub above: U256,
}

impl Mark {
    /// The view of `m`'s next nonce, by the contract's kind (ua-mtx-merge plan T14): `mtxNonce(bytes32 id, batch)` on a token, the
    /// router and a mandate wallet (one nonce map on ids, CTR-UA-0026: an address envelope's `from` padded);
    /// `mtxNonce(address, batch)` on `SmartKeyAccount`. A router op of a derived subject (G1, CTR-GOV-0033): `mtxNonceFor(target,
    /// from, batch)`, the map of the registry the router checks it on (a native id has one map, `mtxNonce`).
    pub fn nonce(m: &MetaRef) -> Self {
        let data = if let Some(target) = m.gov_target.filter(|_| m.from[..12] != [0u8; 12]) {
            crate::abi::IGovRouterNonce::mtxNonceForCall {
                target,
                from: m.from,
                lane: m.batch,
            }
            .abi_encode()
        } else if m.addr_nonce {
            IToken::mtxNonceCall {
                from: Address::from_word(m.from),
                batch: m.batch,
            }
            .abi_encode()
        } else {
            nonce_of(m.from, m.batch)
        };
        Self::call(m.token, "mtxNonce", data, 0, m.nonce)
    }

    fn call(at: Address, view: &'static str, data: Vec<u8>, word: usize, above: U256) -> Self {
        Self {
            at,
            view,
            ask: Ask::Call(data.into()),
            word,
            above,
        }
    }

    pub fn used(&self, answer: &[u8]) -> Result<bool, String> {
        Ok(word_at(answer, self.word)? > self.above)
    }
}

pub(crate) fn nonce_of(from: B256, batch: U256) -> Vec<u8> {
    IMtxIds::mtxNonceCall { from, batch }.abi_encode()
}

/// The word of `poolConfig()` that is `aspUA`: past the offset of the one struct, its sixth member.
pub(crate) const ASP_WORD: usize = 6;

pub(crate) fn word_at(answer: &[u8], i: usize) -> Result<U256, String> {
    answer
        .get(i * 32..i * 32 + 32)
        .map(U256::from_be_slice)
        .ok_or_else(|| format!("an answer of {} bytes", answer.len()))
}

/// The mark of a job of `row` on the contract `at` that has no lane of its own (an envelope's or a payment's: [`Mark::nonce`]).
pub(crate) fn of_row(row: &Row, vals: &HashMap<String, Val>, at: Address) -> Option<Mark> {
    use IPqzMarks as P;
    use IRecordMarks as R;
    use IZetherMarks as Z;
    let val = |n: &str| field_val(&row.fields, vals, n);
    let id = |n: &str| val(n).as_ref().and_then(word_of);
    let num = |n: &str| Some(val(n)?.as_uint()?.0);
    let n64 = |n: &str| num(n).map(|x| x.saturating_to::<u64>());
    let digest = |n: &str| {
        let v = val(n)?;
        let t = v.as_tuple()?;
        Some(PoolDigest {
            w0: t[0].as_uint()?.0,
            w1: t[1].as_uint()?.0,
        })
    };
    let call = |view, data, word, above| Some(Mark::call(at, view, data, word, above));
    let set = |view, data, word| call(view, data, word, U256::ZERO);
    // a counter the contract takes one by one: used from `n` on
    let reached = |view, data, word, n: U256| call(view, data, word, n.checked_sub(U256::from(1))?);
    let scope = |tag: &str, ids: &[B256]| {
        let mut b = keccak256(tag).to_vec();
        ids.iter().for_each(|w| b.extend(w.0));
        keccak256(b)
    };
    let scoped = |scope: B256, nonce: u64| {
        set(
            "nonceUsed",
            R::nonceUsedCall { scope, nonce }.abi_encode(),
            0,
        )
    };
    let order = |hash: B256, dex: bool| {
        Some(Mark {
            at,
            view: "pulled",
            ask: Ask::Order { hash, dex },
            word: 0,
            above: U256::ZERO,
        })
    };
    let zether = row.contracts.contains(&"zether");
    match (row.entry, row.name) {
        // the payer's own lane on the fee's token; the inner call's mark is a second one ([`crate::typed::Op::marks`])
        ("mtxRelayFee", _) => call(
            "the relay fee's mtxNonce",
            nonce_of(id("from")?, num("batch")?),
            0,
            num("nonce")?,
        ),
        ("mtxExecuteAsOwner", _) => {
            let data = IToken::mtxNonceCall {
                from: at,
                batch: U256::ZERO,
            };
            call("mtxNonce", data.abi_encode(), 0, num("nonce")?)
        }
        ("mtxLiquidity", _) => order(word("LiquidityOrder", &val("p.order")?), true),

        ("mtxRollOverSigned", "ZetherRollOver") => call(
            "accountState",
            Z::accountStateCall { account: id("ua")? }.abi_encode(),
            5,
            num("accSeq")?,
        ),
        ("mtxSetRollOverMode", "ZetherSetRollOverMode") => call(
            "accountState",
            Z::accountStateCall { account: id("ua")? }.abi_encode(),
            8,
            num("modeNonce")?,
        ),
        ("mtxRollOverSigned", "PqzRollOver") => call(
            "pqzAccount",
            P::pqzAccountCall {
                ua: id("ua")?,
                keyVersion: n64("keyVersion")?,
            }
            .abi_encode(),
            10,
            num("rollSeq")?,
        ),

        ("mtxPoolDepositPublic", _) if zether => call(
            "poolNonce",
            Z::poolNonceCall {
                ua: id("depositor")?,
            }
            .abi_encode(),
            0,
            num("nonce")?,
        ),
        ("mtxPoolDepositHidden", _) if zether => set(
            "poolDeposit",
            Z::poolDepositCall {
                label: id("statement.label")?,
            }
            .abi_encode(),
            6,
        ),
        ("mtxPoolSetAspRoot", _) => reached(
            "poolAspRoots",
            Z::poolAspRootsCall {}.abi_encode(),
            30,
            num("seq")?,
        ),
        ("mtxPoolRagequit", _) if zether => nullifier(at, id("statement.nullifier")?),
        ("mtxPoolWithdraw" | "mtxPoolWithdrawHidden" | "mtxPoolWithdrawHiddenSecondAuditor", _)
            if zether =>
        {
            nullifier(at, id("w.nullifier")?)
        }
        ("mtxPoolPayWithTax" | "mtxPoolPayWithTaxSecondAuditor", _) if zether => {
            nullifier(at, id("p.nullifier")?)
        }

        ("mtxPoolDepositPublic", _) => call(
            "mtxNonce",
            nonce_of(id("d.depositor")?, num("d.batch")?),
            0,
            num("d.nonce")?,
        ),
        ("mtxPoolPostAspRoot", _) => Some(Mark {
            at,
            view: "mtxNonce",
            ask: Ask::AspNonce {
                batch: num("a.batch")?,
            },
            word: 0,
            above: num("a.nonce")?,
        }),
        // the record's status: 1 the credit waits, 2 in the tree
        ("mtxPoolDepositComplete", _) => call(
            "poolDeposit",
            P::poolDepositCall {
                n: n64("n.depositNo")?,
            }
            .abi_encode(),
            10,
            U256::from(1),
        ),
        (
            "mtxPoolWithdraw"
            | "mtxPoolWithdrawHidden"
            | "mtxPoolWithdrawStepA"
            | "mtxPoolWithdrawHiddenSecondAuditor"
            | "mtxPoolWithdrawStepASecondAuditor",
            _,
        ) => spent(at, digest("w.nullifier")?),
        ("mtxPoolRagequit", _) => spent(at, digest("r.nullifier")?),
        // step A has spent the nullifier: the second step's own flag, and the link's
        ("mtxPoolWithdrawStepB" | "mtxPoolPayWithTax", _) => set(
            "poolStepA",
            P::poolStepACall {
                nf: digest("b.nullifier")?,
            }
            .abi_encode(),
            6,
        ),
        // SAU-0033: a step A made with a second auditor has a record of its own, which `poolStepA` answers as empty; the built
        // record's fields come first in it
        ("mtxPoolWithdrawStepBSecondAuditor" | "mtxPoolPayWithTaxSecondAuditor", _) => set(
            "poolStepASecondAuditor",
            P::poolStepASecondAuditorCall {
                nullifier: digest("b.nullifier")?,
            }
            .abi_encode(),
            6,
        ),
        ("mtxPoolLink", _) => set(
            "poolLink",
            P::poolLinkCall {
                nf: digest("l.nullifier")?,
            }
            .abi_encode(),
            5,
        ),

        ("createSession", _) => scoped(
            scope("scaas/pqchat/v1/scope/session", &[id("s.creator")?]),
            n64("s.nonce")?,
        ),
        ("rekey", _) => scoped(
            scope(CHAT_EPOCH, &[id("e.sessionId")?, id("e.author")?]),
            n64("e.nonce")?,
        ),
        ("commit", _) => scoped(
            scope(CHAT_EPOCH, &[id("c.sessionId")?, id("c.author")?]),
            n64("c.nonce")?,
        ),
        ("leave" | "treeLeave", _) => scoped(
            scope(CHAT_EPOCH, &[id("l.sessionId")?, id("l.member")?]),
            n64("l.nonce")?,
        ),
        ("remove" | "treeRemove", _) => scoped(
            scope(CHAT_EPOCH, &[id("r.sessionId")?, id("r.admin")?]),
            n64("r.nonce")?,
        ),
        ("postMessage", _) => {
            let v = val("m.device")?;
            let mut device = B256::ZERO;
            device[..16].copy_from_slice(v.as_fixed_bytes()?.0.get(..16)?);
            let ids = [id("m.epochId")?, id("m.sender")?, device];
            scoped(
                scope("scaas/pqchat/v1/scope/message", &ids),
                n64("m.counter")?,
            )
        }
        ("createTopic", _) => {
            let data = R::topicNonceUsedCall {
                admin: id("t.admin")?,
                nonce: n64("t.nonce")?,
            };
            set("topicNonceUsed", data.abi_encode(), 0)
        }
        ("postEntry", _) => {
            let data = R::entryNonceUsedCall {
                topicId: id("e.topicId")?,
                author: id("e.author")?,
                nonce: n64("e.nonce")?,
            };
            set("entryNonceUsed", data.abi_encode(), 0)
        }
        // an edit's nonce is in the scope of a topic it does not name: its version, which the contract takes one by one
        ("editEntry", _) => {
            let data = R::entryRowsCall {
                entryIds: vec![id("e.entryId")?],
                viewer: B256::ZERO,
            };
            // one row of a list: past the list's offset, its length and the row's own offset
            reached(
                "entryRows",
                data.abi_encode(),
                3 + ENTRY_ROW_VERSIONS,
                num("e.version")?,
            )
        }
        ("updateTopic", _) => {
            let data = R::topicOfCall {
                topicId: id("u.topicId")?,
            };
            reached("topicOf", data.abi_encode(), 1, num("u.seq")?)
        }
        ("setTopicWriter", _) => {
            let data = R::writerOfCall {
                topicId: id("w.topicId")?,
                ua: id("w.writer")?,
            };
            reached("writerOf", data.abi_encode(), 1, num("w.seq")?)
        }
        ("voteEntry", _) => {
            let data = R::voteOfCall {
                entryId: id("v.entryId")?,
                ua: id("v.voter")?,
            };
            reached("voteOf", data.abi_encode(), 1, num("v.seq")?)
        }

        ("createVault", _) => scoped(
            scope("scaas/pqvault/v1/scope/vault", &[id("v.creator")?]),
            n64("v.nonce")?,
        ),
        ("rekeyVault", _) => scoped(
            scope(VAULT_EPOCH, &[id("e.vaultId")?, id("e.author")?]),
            n64("e.nonce")?,
        ),
        ("leaveVault", _) => scoped(
            scope(VAULT_EPOCH, &[id("l.vaultId")?, id("l.member")?]),
            n64("l.nonce")?,
        ),
        ("removeVaultMembers", _) => scoped(
            scope(VAULT_EPOCH, &[id("r.vaultId")?, id("r.admin")?]),
            n64("r.nonce")?,
        ),
        ("createItem", _) => scoped(
            scope(VAULT_ITEM, &[id("it.vaultId")?, id("it.author")?]),
            n64("it.nonce")?,
        ),
        ("createItems", _) => scoped(
            scope(VAULT_ITEM, &[id("b.vaultId")?, id("b.author")?]),
            n64("b.nonce")?,
        ),
        ("editItem", _) => {
            let data = R::itemOfCall {
                itemId: id("d.itemId")?,
            };
            reached("itemOf", data.abi_encode(), 1, num("d.version")?)
        }
        _ => None,
    }
}

const CHAT_EPOCH: &str = "scaas/pqchat/v1/scope/epoch";
const VAULT_EPOCH: &str = "scaas/pqvault/v1/scope/epoch";
const VAULT_ITEM: &str = "scaas/pqvault/v1/scope/item";
/// `EntryRow.versionCount`: its place among the row's words (`ref` is four, `mediaType` its offset).
const ENTRY_ROW_VERSIONS: usize = 10;

fn nullifier(at: Address, nf: B256) -> Option<Mark> {
    let data = IZetherMarks::poolNullifierCall { nf }.abi_encode();
    Some(Mark::call(at, "poolNullifier", data, 0, U256::ZERO))
}

fn spent(at: Address, nf: PoolDigest) -> Option<Mark> {
    let data = IPqzMarks::poolNullifierCall { nf }.abi_encode();
    Some(Mark::call(at, "poolNullifier", data, 6, U256::ZERO))
}

/// A wrap order: `pulled` on the underlying, whose hash it is (`WrappedLib._wrapHash`). A landing pulls the whole `amount` but the
/// remainder of the wrap, less than one unit's price, so no second landing fits; a cancel writes `amount`; an escrow wrap always
/// reverts. Any record is an order the contract refuses for good.
pub(crate) fn of_wrap_order(underlying: Address, hash: B256) -> Mark {
    Mark {
        at: underlying,
        view: "pulled",
        ask: Ask::Order { hash, dex: false },
        word: 0,
        above: U256::ZERO,
    }
}

const MANY: &str = "an operator's job of many orders: each order keeps its own record, and one used says nothing of the others";
const REPEATS: &str = "landing it twice changes nothing: what it cancels stays cancelled";
const REGISTRY: &str =
    "the registry refuses a second one, or it changes nothing: the state it asks for is there";
const ANYONE: &str = "carries no signature: anyone may send it, and a second one changes nothing";

/// The entries without a one-shot mark, each with the reason. A `dead` of one misleads nobody into signing twice, but of [`MANY`]:
/// [`of_many`] ends those as unknown.
pub const NO_MARK: &[(&str, &str)] = &[
    ("mtxSettle", MANY),
    ("mtxExchange", MANY),
    ("mtxExchangeVia", MANY),
    ("mtxExchangeBatch", MANY),
    ("mtxHybrid", MANY),
    ("mtxHybridVia", MANY),
    ("mtxCancelOrder", REPEATS),
    ("mtxCancelOrders", REPEATS),
    ("mtxInvalidateNonces", REPEATS),
    ("register", REGISTRY),
    ("registerMsig", REGISTRY),
    ("registerWebAuthn", REGISTRY),
    ("registerMuSig2", REGISTRY),
    ("registerFrost", REGISTRY),
    ("registerBlsMulti", REGISTRY),
    ("setKemKey", REGISTRY),
    ("setPaymentKemKey", REGISTRY),
    ("setPaymentRequest", REGISTRY),
    ("storePqzPop", REGISTRY),
    ("setPqzKey", REGISTRY),
    ("setPqzScopedKey", REGISTRY),
    ("storePqzScopedPop", REGISTRY),
    ("acceptMembership", REGISTRY),
    ("updateMsig", REGISTRY),
    ("cacheExpandedKey", ANYONE),
    ("deploy", ANYONE),
    ("createPublicWraps", ANYONE),
    ("addWraps", ANYONE),
    ("addPathList", ANYONE),
    ("addPathKeys", ANYONE),
    ("addPath", ANYONE),
    ("storeMessage", ANYONE),
    ("addVaultWraps", ANYONE),
];

/// Whether `entry` stands in [`NO_MARK`].
pub(crate) fn no_mark(entry: &str) -> bool {
    NO_MARK.iter().any(|n| n.0 == entry)
}

/// Whether `data` calls an operator's job of many orders, itself or behind a relay fee: no mark says how it ended, and landing it twice
/// is not harmless, so it has no reading (NODE-LANE-0009). The fee's own nonce unused does not say that the orders are.
pub fn of_many(data: &[u8]) -> bool {
    let named = |entry: &str| NO_MARK.iter().any(|n| n.0 == entry && n.1 == MANY);
    let many = |data: &[u8]| {
        data.get(..4).is_some_and(|sel| {
            let mut rows = crate::typed::rows().iter();
            rows.any(|r| r.selector[..] == *sel && named(r.entry))
        })
    };
    many(data) || crate::guard::relayed(data).is_some_and(|call| many(&call))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::typed::{nested, rows};
    use alloy::primitives::I256;

    /// A value of `ty` with no zero in it: a counter that starts at 1 has no mark below that.
    fn sample(ty: &str) -> Val {
        if let Some((el, n)) = ty.strip_suffix(']').and_then(|t| t.rsplit_once('[')) {
            return match n.parse::<usize>() {
                Ok(n) => Val::FixedArray(vec![sample(el); n]),
                Err(_) => Val::Array(vec![sample(el)]),
            };
        }
        if let Some(f) = nested(ty) {
            return Val::Tuple(f.iter().map(|(t, _)| sample(t)).collect());
        }
        match ty {
            "address" => Val::Address(Address::repeat_byte(7)),
            "bool" => Val::Bool(true),
            "bytes" => Val::Bytes(vec![7; 3]),
            "string" => Val::String("seven".into()),
            t if t.starts_with("bytes") => {
                Val::FixedBytes(B256::repeat_byte(7), t[5..].parse().unwrap())
            }
            t if t.starts_with("int") => Val::Int(I256::ONE, t[3..].parse().unwrap()),
            t => Val::Uint(
                U256::from(7),
                t.strip_prefix("uint").unwrap().parse().unwrap(),
            ),
        }
    }

    /// Every row a job may name has a mark or stands in [`NO_MARK`], never both, and the list names no entry without a row. A `dead` of
    /// a row that neither has would tell its subject to sign again, and nobody would have read whether the first one landed.
    #[test]
    fn every_row_has_a_mark_or_a_reason() {
        let at = Address::repeat_byte(0x70);
        let mut listed = std::collections::BTreeSet::new();
        let mut marked = 0;
        for row in rows().iter().filter(|r| !r.entry.is_empty()) {
            // a nonce of the envelope or of the payment in it: `Work.meta`; a wrap order's record is on the underlying
            let has = |n: &str| row.fields.iter().any(|f| f.1 == n);
            let lane = row.enveloped || has("payment") || row.name == "UAWrapOrder";
            let vals: HashMap<_, _> = row
                .fields
                .iter()
                .map(|(t, n)| (n.clone(), sample(t)))
                .collect();
            let mark = of_row(row, &vals, at);
            let none = NO_MARK.iter().find(|n| n.0 == row.entry);
            let of = format!("{} {} {:?}", row.name, row.entry, row.contracts);
            assert_eq!(
                usize::from(lane) + usize::from(mark.is_some()) + usize::from(none.is_some()),
                1,
                "{of}"
            );
            listed.extend(none.map(|n| n.0));
            if let Some(m) = mark {
                assert_eq!(m.at, at, "{of}");
                let mut answer = vec![0; 32 * (m.word + 1)];
                assert!(!m.used(&answer).unwrap(), "{of}: an empty record");
                answer.fill(0xff);
                assert!(m.used(&answer).unwrap(), "{of}");
                assert!(
                    m.used(&answer[1..]).is_err(),
                    "{of}: a short answer is no reading"
                );
                marked += 1;
            }
        }
        assert_eq!(
            listed.len(),
            NO_MARK.len(),
            "an entry of the list has no row"
        );
        println!("{marked} rows with a mark of their own");
    }

    /// SAU-0033, SAU-0072: a payout with a second auditor has its twin's mark, but the second steps with C: their step A is recorded
    /// apart, so `poolStepA` would call every one of them unused for ever, and a job that landed `dead`.
    #[test]
    fn a_payout_with_a_second_auditor_has_a_mark_of_its_own_record() {
        let at = Address::repeat_byte(0x70);
        let of = |entry: &str, kind: &str| {
            let row = rows()
                .iter()
                .find(|r| r.entry == entry && r.contracts == [kind])
                .unwrap();
            let vals: HashMap<_, _> = row
                .fields
                .iter()
                .map(|(t, n)| (n.clone(), sample(t)))
                .collect();
            let m = of_row(row, &vals, at).unwrap();
            let Ask::Call(data) = m.ask else {
                panic!("{entry}: a view")
            };
            (m.view, data[..4].to_vec(), m.word)
        };
        for (entry, kind) in [
            ("mtxPoolWithdrawHidden", "zether"),
            ("mtxPoolPayWithTax", "zether"),
            ("mtxPoolWithdrawHidden", "pqz"),
            ("mtxPoolWithdrawStepA", "pqz"),
        ] {
            let with = of(&format!("{entry}SecondAuditor"), kind);
            assert_eq!(with, of(entry, kind), "{kind} {entry}");
        }
        for entry in ["mtxPoolWithdrawStepB", "mtxPoolPayWithTax"] {
            let (view, asked, word) = of(&format!("{entry}SecondAuditor"), "pqz");
            // `IPqzSecondAuditor.poolStepASecondAuditor((uint256,uint256))`, its record's first member the built record
            let sel = &keccak256("poolStepASecondAuditor((uint256,uint256))")[..4];
            assert_eq!(
                (view, &asked[..], word),
                ("poolStepASecondAuditor", sel, 6),
                "{entry}"
            );
            assert_eq!(of(entry, "pqz").0, "poolStepA", "{entry}: the control");
        }
    }
}
