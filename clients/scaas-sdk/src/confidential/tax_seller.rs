// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The seller's read of its incoming taxed payments (taxed-payment spec §6.5, PTX-0034, PTX-0035): the class and the reference
//! from the payment's record and blob, which are state, and the tax words of the landing from the landed call, which is not. The
//! call is the one the token's own event names, never one a caller hands over: a transaction that reverted, or another payment's,
//! can carry any words. Where the token logs its proofs the logged header holds the same words, for a payment made through
//! another contract. Neither there: the terms are not read, and the comparison ([`crate::tax::seller`]) matches nothing.
//!
//! The payee's envelope is opened after the last request, so no request depends on what it holds. The net itself is not opened
//! here: the wallet library reads no single taxed credit of a registry key yet, and this SDK holds no scoped key. UNAUDITED.
use super::pqz::holder;
use crate::line::{malformed, view_at, At};
use crate::op::{addr20, evm, hex, KeyRef};
use crate::records::{small, word};
use crate::tax::invoice::{InvoiceReference, TaxInvoice};
use crate::tax::seller::{seller_match, TaxOpened, TaxReceived, TaxSellerMatch};
use crate::tax::terms::shieldScaleCall;
use crate::tax::TaxClassView;
use crate::SdkError;
use alloy::primitives::{Address, B256};
use alloy::rpc::types::Filter;
use alloy::sol_types::SolEvent;
use scaas_rpc::evm::{EvmPool, LOG_RANGE_MAX};
use scaas_rpc::pool::ReadError;
use scaas_rpc::Purpose;
use scaas_ua::facade::pqz::{MainBlob, TaxedBlob};
use scaas_ua::tax::{TaxClass, TaxWords};

type W = [u8; 32];

pub(super) mod abi {
    alloy::sol! {
        #[derive(Debug, Default, PartialEq, Eq)]
        struct TaxedBlobView {
            uint8 part; bool opening; bool auditorOn; bool feeLeg; bool envelope0; bool envelope1; bool sealedRef;
            uint8 taxClass; uint32 auditorEpoch; bytes32 auditorUA; address other; bool pool; bool feeShared;
            bool shared; uint8 auditorCheck;
        }
        event ConfidentialPaymentTaxed(bytes32 indexed entryRef, bytes32 indexed fromUA, bytes32 indexed payee,
            bytes32 taxAccount, bytes32 feePayee, bytes32 beneficiary, uint256 fee, uint64 sendCounter, bytes32 payId,
            uint8 taxClass, address blob, address feeBlob);
        event PqzDebitProof(address indexed blob, bytes32 indexed ua, uint64 indexed sendCounter, bytes header, bytes proof);
        function taxedBlob(address blob) external view returns (TaxedBlobView memory);
        function taxedEntry(bytes32 entryRef) external view returns (address blob, TaxedBlobView memory record);
    }
}
use abi::*;

/// The payments after which one call ends, at the end of the block it is in.
const RECEIVED_MAX: usize = 256;
/// The words of the rule block in a logged header, after its 640 bytes of statement head: the rates and bounds are 3 to 6.
const BLOCK: usize = 640;

/// The seller's incoming taxed payments between two blocks.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct PqzTaxReceivedRequest {
    /// the seller's UA key
    pub signer: KeyRef,
    pub chain: String,
    pub token: String,
    pub from_block: u64,
    /// `None`: the final block; at most 10,000 blocks from `from_block`
    pub to_block: Option<u64>,
}

/// One payment as read, before anything of it is opened.
#[derive(Clone, PartialEq)]
struct Landed {
    received: TaxReceived,
    code: Vec<u8>,
    record: TaxedBlob,
}

pub(super) fn record(v: &TaxedBlobView) -> TaxedBlob {
    TaxedBlob {
        part: v.part,
        pool: v.pool,
        fee_shared: v.feeShared,
        opening: v.opening,
        auditor_on: v.auditorOn,
        fee_leg: v.feeLeg,
        envelope0: v.envelope0,
        envelope1: v.envelope1,
        sealed_ref: v.sealedRef,
        tax_class: v.taxClass,
        auditor_epoch: v.auditorEpoch,
        auditor_ua: v.auditorUA.0,
        other: v.other.into_array(),
    }
}

/// `PqzPayWithTaxArgs`' types, and the entry's two forms around them (its struct has more fields than a decoded tuple can).
const ARGS: &str = "(uint64,uint256,uint256,bytes32,uint64,bytes32,bytes16,bytes32,bytes,bytes,bytes,bytes32,bytes32,bytes32,\
uint8,uint32,uint64,uint32,uint64,uint64,uint32,uint64,bytes32,bytes,uint64,bytes,uint64,bytes,bytes,bytes,bytes,bytes,bytes,\
bytes,bytes,bytes,(bytes,bytes32,bytes),(bytes,bytes32,bytes),(bytes,bytes32,bytes),(bytes,bytes32,bytes),(bytes,bytes32,bytes))";
const ENVELOPE: &str = "(bytes32,uint256,uint256,uint256,uint32,address,uint256,address)";
const SIG: &str = "(bytes,bytes,(uint16,(uint16,bytes)[],bytes)[])";
/// The auditor's words between the arguments and the proof (CTR-GOV-0037).
const AUDITOR: &str = "bytes32,uint64,uint8";
const VERDICT: &str = "(address,uint256,bytes32,bytes32,bytes32,uint32,uint64)";

/// The class and words a landed call of the token's own entry carried, when it is the call that made the blob of `salt`: the
/// head words of its argument struct, which a relayed call holds behind the eight words of its envelope.
fn of_call(input: &[u8], salt: &[u8; 16]) -> Option<(u8, TaxWords)> {
    let selector = |types: String| {
        let f = format!("mtxConfidentialPayWithTax({types},({VERDICT},{SIG}))");
        scaas_ua::keccak256(f.as_bytes())
    };
    let (called, body) = input.split_at_checked(4)?;
    let is = |types: String| selector(types).starts_with(called);
    let head = if is(format!("{ARGS},{AUDITOR},bytes,{SIG},bytes")) {
        0
    } else if is(format!(
        "{ENVELOPE},{ARGS},{AUDITOR},bytes,{SIG},bytes,{SIG}"
    )) {
        8 * 32
    } else {
        return None;
    };
    let args = small(body, head, body.len() as u64)?;
    let number = |i: usize| number(body, args + 32 * i);
    let words = TaxWords {
        rate_lo: number(15)?.try_into().ok()?,
        floor: number(16)?,
        rate_hi: number(17)?.try_into().ok()?,
        cap: number(18)?,
    };
    let class = number(14)?.try_into().ok()?;
    let made = word(body, args + 6 * 32)?.starts_with(salt);
    made.then_some((class, words))
}

/// The number of at most 64 bits in the word at byte `at`.
fn number(b: &[u8], at: usize) -> Option<u64> {
    let w = word(b, at)?;
    let (hi, lo) = w.split_at(24);
    (hi.iter().all(|x| *x == 0)).then(|| lo.try_into().ok().map(u64::from_be_bytes))?
}

/// The words of a logged statement header.
fn of_header(header: &[u8]) -> Option<TaxWords> {
    let number = |i: usize| number(header, BLOCK + 32 * i);
    Some(TaxWords {
        rate_lo: number(3)?.try_into().ok()?,
        floor: number(4)?,
        rate_hi: number(5)?.try_into().ok()?,
        cap: number(6)?,
    })
}

/// Every taxed payment to `payee` whose event is in `[from, to]`, read at `at`'s block by `at`'s endpoint.
async fn landed(
    pool: &EvmPool,
    at: At,
    token: Address,
    chain_uid: &str,
    payee: W,
    from: u64,
    to: Option<u64>,
) -> Result<Vec<Landed>, ReadError> {
    let at = &at;
    let to = to.unwrap_or(at.number);
    let taxed = Filter::new()
        .address(token)
        .event_signature(ConfidentialPaymentTaxed::SIGNATURE_HASH)
        .topic3(B256::from(payee));
    let logs = pool.logs_at(at, from, to, &taxed).await?;
    let scale = view_at(pool, at, token, shieldScaleCall {}).await?;
    let mut out: Vec<Landed> = vec![];
    for l in logs {
        let bad = |what: &'static str| malformed(at, what);
        let block = l
            .block_number
            .ok_or_else(|| bad("a log without its block"))?;
        // a block's payments are answered whole, so the next call goes on after the last one's
        if out.len() >= RECEIVED_MAX && out.last().is_some_and(|x| x.received.block != block) {
            break;
        }
        let e = ConfidentialPaymentTaxed::decode_raw_log(l.topics.iter().copied(), &l.data)
            .map_err(|_| bad("an event that does not decode"))?;
        // from here the payment is what state holds of it, the event only named it
        let entry = view_at(
            pool,
            at,
            token,
            taxedEntryCall {
                entryRef: e.entryRef,
            },
        )
        .await?;
        let r = record(&entry.record);
        let code = pool.code_at(at, entry.blob).await?;
        let b = MainBlob::parse(&code, &r).map_err(|_| bad("not the blob its record says"))?;
        if b.payee != payee {
            return Err(bad("another payee's payment"));
        }
        let mut words = None;
        if let Some(id) = l.tx_hash {
            words = pool
                .tx_by_hash_at(at, id)
                .await?
                .filter(|t| t.to == Some(token))
                .and_then(|t| of_call(&t.input, &b.salt))
                .filter(|(class, _)| *class == r.tax_class)
                .map(|(_, words)| words);
        }
        if words.is_none() {
            let logged = Filter::new()
                .address(token)
                .event_signature(PqzDebitProof::SIGNATURE_HASH)
                .topic1(B256::left_padding_from(entry.blob.as_slice()));
            let logs = pool.logs_at(at, block, block, &logged).await?;
            words = logs.first().and_then(|l| {
                let p = PqzDebitProof::decode_raw_log(l.topics.iter().copied(), &l.data).ok()?;
                of_header(&p.header)
            });
        }
        let received = TaxReceived {
            chain_uid: chain_uid.into(),
            token: hex(token.as_slice()),
            entry_ref: hex(e.entryRef.as_slice()),
            block,
            from: hex(e.fromUA.as_slice()),
            payee: hex(&b.payee),
            tax_account: hex(&b.tax_account),
            pay_id: hex(&b.pay_id),
            tax_class: r.tax_class,
            terms: words.map(|words| {
                TaxClassView::from(&TaxClass {
                    id: r.tax_class,
                    retired: false,
                    words,
                })
            }),
            reference: None,
            shield_scale: scale.to_string(),
        };
        out.push(Landed {
            received,
            code: code.to_vec(),
            record: r,
        });
    }
    Ok(out)
}

impl super::Confidential {
    /// The taxed payments that landed for the seller `r.signer` on `r.token`, in the order of the chain: each with its class, the
    /// tax words of its landing where the landed call is found, and the reference out of the seller's envelope. An answer of 256 or
    /// more may be cut, after a whole block: ask again from the last one's `block` + 1. The pool's codes; `Argument`: a range
    /// above 10,000 blocks.
    pub async fn pqz_tax_received(
        &self,
        r: PqzTaxReceivedRequest,
    ) -> Result<Vec<TaxReceived>, SdkError> {
        let sdk = self.sdk.clone();
        self.sdk
            .spawn(async move {
                let (ua, (seed, _)) = holder(&sdk, &r.signer, 0)?;
                let (chain_profile, _, pool) = evm(&sdk, &r.chain)?;
                let token = Address::from(addr20(&r.token.to_ascii_lowercase())?);
                let (p, uid) = (&pool, chain_profile.chain_uid.as_str());
                let (from, to) = (r.from_block, r.to_block);
                if to.is_some_and(|t| t < from || t - from >= LOG_RANGE_MAX) {
                    return Err(SdkError::Argument);
                }
                let read = |at: At| landed(p, at, token, uid, ua, from, to);
                let all = crate::line::read_one(
                    p,
                    crate::op::final_block(&chain_profile),
                    // the blob it answers is opened with the seller's payment KEM key
                    Purpose::FeedsDecryption,
                    read,
                )
                .await?;
                // nothing is asked of a node past this line
                all.into_iter()
                    .map(|l| {
                        let mut out = l.received;
                        let b =
                            MainBlob::parse(&l.code, &l.record).map_err(|_| SdkError::Internal)?;
                        if let Some(e) = b.envelopes[0] {
                            let k = seed.wallet.payment_kem_key(ua, 2, e.kem_version)?;
                            let uid: W = crate::op::unhex(&out.chain_uid)?
                                .try_into()
                                .map_err(|_| SdkError::Argument)?;
                            let opened = k.open_pay_envelope(&uid, &token.into_array(), &b)?;
                            out.reference = opened.map(|x| InvoiceReference {
                                salt: hex(&x.salt),
                                pay_no: hex(&x.pay_no),
                            });
                        }
                        Ok(out)
                    })
                    .collect()
            })
            .await
    }

    /// `received` against the seller's `invoice`, with what its key opened of it (`None`: the net is then not compared, and the
    /// payment is not reported as paid). Asks nothing.
    pub async fn pqz_tax_seller_match(
        &self,
        received: TaxReceived,
        invoice: TaxInvoice,
        opened: Option<TaxOpened>,
    ) -> Result<TaxSellerMatch, SdkError> {
        self.sdk
            .spawn(async move { seller_match(&received, &invoice, opened) })
            .await
    }
}
