//! Mô-đun `indexer`: chỉ gửi vùng đã final, chỉ khi đủ quorum (spec §3.3).
use std::sync::Arc;
use std::time::Duration;

use alloy::eips::{BlockId, RpcBlockHash};
use alloy::network::TransactionBuilder;
use alloy::primitives::{b256, Address, B256};
use alloy::providers::{DynProvider, Provider};
use alloy::rpc::types::{Filter, Log, TransactionRequest};
use alloy::sol_types::{SolCall, SolEvent};
use serde_json::{json, Value};
use tracing::{info, warn};

use crate::abi::{
    IGovernance, IPqzEvents, IPqzToken, IRegulatedToken, IRelayFeeRouter, IToken, IUALedger,
    IUARegistry,
};
use crate::chain::{halted, Chain, SimError, VIEW_GAS};
use crate::external_pull::ExternalPull;
use crate::finality::{next_range, quorum_ok, safe_head, Mode};
use crate::store::{AuditorChange, AuditorEntry, AuditorRows, Backend, SecondAuditorEntry};

const MAX_SPAN: u64 = 1000;

/// An id in row field `k` as the client's ingest takes it (20-byte addresses only, review C1): a native id (top 96 bits
/// zero) is its address; a derived UA is `UA_POOL`, the holder ERC-20 observers see for every UA move, with the id
/// itself in `<k>_ua`.
fn put_id(v: &mut Value, k: &str, w: B256) {
    match crate::metatx::native(&w) {
        Some(a) => v[k] = json!(format!("{a:#x}")),
        None => {
            v[k] = json!(format!("{:#x}", crate::metatx::ua_pool()));
            v[format!("{k}_ua")] = json!(format!("{w:#x}"));
        }
    }
}

/// The id of row field `k`: `<k>_ua` for a derived UA, else the address (joins compare ids, never `UA_POOL`).
fn who(v: &Value, k: &str) -> Option<String> {
    v[format!("{k}_ua")]
        .as_str()
        .or_else(|| v[k].as_str())
        .map(str::to_string)
}

/// Log đã giải mã theo đúng khoá ExternalPull đọc (`dms_blockchain` `_decode`). None = không phải
/// event ta theo dõi, hoặc log thiếu vị trí (log pending) — loại.
pub fn encode_event(log: &Log) -> Option<Value> {
    let mut v = json!({
        "contract": format!("{:#x}", log.address()),
        "block_number": log.block_number?,
        "block_hash": format!("{:#x}", log.block_hash?),
        "tx_hash": format!("{:#x}", log.transaction_hash?),
        "log_index": log.log_index?,
    });
    let topic0 = *log.topic0()?;
    if topic0 == IToken::PaymentSettled::SIGNATURE_HASH {
        let e = log.log_decode::<IToken::PaymentSettled>().ok()?.inner.data;
        v["event"] = json!("PaymentSettled");
        v["from"] = json!(format!("{:#x}", e.from));
        v["to"] = json!(format!("{:#x}", e.to));
        v["amount"] = json!(e.amount.to_string());
        v["fee"] = json!(e.feeAmount.to_string());
        v["fee_recipient"] = json!(format!("{:#x}", e.feeRecipient));
        v["entry_ref"] = json!(format!("{:#x}", e.entryRef));
    } else if topic0 == IToken::Transfer::SIGNATURE_HASH {
        let e = log.log_decode::<IToken::Transfer>().ok()?.inner.data;
        v["event"] = json!("Transfer");
        v["from"] = json!(format!("{:#x}", e.from));
        v["to"] = json!(format!("{:#x}", e.to));
        v["amount"] = json!(e.value.to_string());
    } else if topic0 == IToken::PaymentMeta::SIGNATURE_HASH {
        // joined to its PaymentSettled, never sent alone (`join_pay_events`)
        // pay-meta-tax spec §3.2: named fields (the old `PaymentMeta(bytes32, bytes)` is in legacy/ua-mtx-merge/3e/indexer.rs);
        // plan T83: `pay_no` the indexed `bytes32` as 0x-hex (0 = none; the v2 text form in legacy/ua-mtx-merge/t83/indexer.rs),
        // `meta_save` whether the token stored the payment's record (`paymentsOf(pay_no)`)
        let e = log.log_decode::<IToken::PaymentMeta>().ok()?.inner.data;
        v["event"] = json!("PaymentMeta");
        v["entry_ref"] = json!(format!("{:#x}", e.payId));
        v["pay_no"] = json!(format!("{:#x}", e.payNo));
        v["meta_save"] = json!(e.save);
        v["meta_schema"] = json!(e.schema);
        v["meta_body"] = json!(format!("0x{}", alloy::hex::encode(&e.body)));
    } else if topic0 == crate::abi::IRegulatedToken::PaymentTaxed::SIGNATURE_HASH {
        // joined to its PaymentSettled (spec §5.4), never sent alone
        let e = log
            .log_decode::<crate::abi::IRegulatedToken::PaymentTaxed>()
            .ok()?
            .inner
            .data;
        v["event"] = json!("PaymentTaxed");
        v["entry_ref"] = json!(format!("{:#x}", e.entryRef));
        put_id(&mut v, "from", e.from);
        put_id(&mut v, "to", e.payee);
        v["tax_recipient"] = json!(format!("{:#x}", e.taxRecipient));
        v["tax_mode"] = json!(e.taxMode);
        v["tax"] = json!(e.tax.to_string());
        v["digest"] = json!(format!("{:#x}", e.digest));
    } else if topic0 == IUALedger::UAPaymentSettled::SIGNATURE_HASH {
        // the UA ledger's payment is a `PaymentSettled` row with ids, as on NEAR and Algorand
        let e = log
            .log_decode::<IUALedger::UAPaymentSettled>()
            .ok()?
            .inner
            .data;
        v["event"] = json!("PaymentSettled");
        put_id(&mut v, "from", e.from);
        put_id(&mut v, "to", e.to);
        v["amount"] = json!(e.amount.to_string());
        v["fee"] = json!(e.feeAmount.to_string());
        v["fee_recipient"] = json!(format!("{:#x}", e.feeRecipient));
        v["entry_ref"] = json!(format!("{:#x}", e.entryRef));
    } else if topic0 == IUALedger::UAMetaTransactionExecuted::SIGNATURE_HASH {
        let e = log
            .log_decode::<IUALedger::UAMetaTransactionExecuted>()
            .ok()?
            .inner
            .data;
        v["event"] = json!("MetaTransactionExecuted");
        put_id(&mut v, "from", e.from);
        v["relayer"] = json!(format!("{:#x}", e.relayer));
        v["batch"] = json!(e.batch.to_string());
        v["nonce"] = json!(e.nonce.to_string());
        v["digest"] = json!(format!("{:#x}", e.digest));
        v["fee_recipient"] = json!(format!("{:#x}", e.feeRecipient));
        v["fee"] = json!(e.fee.to_string());
    } else if topic0 == IRelayFeeRouter::RelayFeePaid::SIGNATURE_HASH {
        let e = log
            .log_decode::<IRelayFeeRouter::RelayFeePaid>()
            .ok()?
            .inner
            .data;
        v["event"] = json!("RelayFeePaid");
        v["entry_ref"] = json!(format!("{:#x}", e.r#ref));
        v["target"] = json!(format!("{:#x}", e.target));
        v["token"] = json!(format!("{:#x}", e.token));
        put_id(&mut v, "from", e.payer);
        put_id(&mut v, "to", e.payee);
        v["amount"] = json!(e.amount.to_string());
    } else if topic0 == IToken::MetaTransactionExecuted::SIGNATURE_HASH {
        let e = log
            .log_decode::<IToken::MetaTransactionExecuted>()
            .ok()?
            .inner
            .data;
        v["event"] = json!("MetaTransactionExecuted");
        v["from"] = json!(format!("{:#x}", e.from));
        v["relayer"] = json!(format!("{:#x}", e.relayer));
        v["batch"] = json!(e.batch.to_string());
        v["nonce"] = json!(e.nonce.to_string());
        v["digest"] = json!(format!("{:#x}", e.digest));
        v["fee_recipient"] = json!(format!("{:#x}", e.feeRecipient));
        v["fee"] = json!(e.fee.to_string());
    } else if !regulated_event(log, topic0, &mut v)
        && !pqz_key_event(log, topic0, &mut v)
        && !pqz_verifier_event(log, topic0, &mut v)
    {
        return None;
    }
    Some(v)
}

/// The topics of [`pqz_key_event`] (group 3g, spec §7.3): the registry's version events and a PQZ token's per-version state events.
pub const PQZ_KEY_TOPICS: [B256; 7] = [
    IUARegistry::UARegistered::SIGNATURE_HASH,
    IUARegistry::UAPqzKeyAdded::SIGNATURE_HASH,
    IUARegistry::UAPqzPopStored::SIGNATURE_HASH,
    IUARegistry::UAPqzKeyCurrent::SIGNATURE_HASH,
    IPqzToken::Credited::SIGNATURE_HASH,
    IPqzToken::Debited::SIGNATURE_HASH,
    IPqzToken::PqzRolledOver::SIGNATURE_HASH,
];

/// CTR-UA-0065 (spec 2026-11-19-registry-verify-only-kinds §12): the chain's registry line as the indexer reads it, from the start
/// check ([`crate::config::read_ua_line`]): every generation (`UARegistered`) and the generations that enable `0x0142` (the PQZ
/// homes, whose key-version events it reads).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Line {
    pub all: Vec<Address>,
    pub pqz: Vec<Address>,
}

impl Line {
    /// A line of one registry that is a PQZ home too (the one-generation chain).
    pub fn one(registry: Address) -> Self {
        Self {
            all: vec![registry],
            pqz: vec![registry],
        }
    }
}

/// The registry's version events only from a PQZ home of the line, `UARegistered` only from a generation of the line, a token's
/// per-version events only from a token (never a registry).
pub fn pqz_key_origin(events: Vec<Value>, line: &Line) -> Vec<Value> {
    let from = |v: &Value, regs: &[Address]| {
        v["contract"]
            .as_str()
            .and_then(|c| c.parse::<Address>().ok())
            .is_some_and(|c| regs.contains(&c))
    };
    let ours = |v: &Value| match v["event"].as_str() {
        Some("UAPqzKeyAdded" | "UAPqzPopStored" | "UAPqzKeyCurrent") => from(v, &line.pqz),
        Some("UARegistered") => from(v, &line.all),
        Some("Credited" | "Debited" | "PqzRolledOver") => !from(v, &line.all),
        _ => true,
    };
    events.into_iter().filter(ours).collect()
}

/// Spec §11.2 (owner P8): the owners of `pqz-mlwe` key hashes seen on the line, kept across ranges (in memory: after a restart a
/// hash proven before it is not seen again). `keys`: `(ua, version) → hash` from `UARegistered` (version 0) and `UAPqzKeyAdded`;
/// `owners`: `hash → ua` from a proof stored and checked (`UAPqzPopStored`, `checked` 1).
#[derive(Debug, Default)]
pub struct PqzOwners {
    keys: std::collections::HashMap<(String, u64), String>,
    owners: std::collections::HashMap<String, String>,
}

/// Spec §11.2, §12 (owner P8): a `pqz-mlwe` key hash owned by two UAs of the line (an older home cannot see a newer one) is
/// flagged on the proof that makes the second owner: `alert`, `pqz_key_owned_twice` = the hash and both UAs. The `UARegistered`
/// rows are read for the version-0 hashes and dropped (no ingest row).
pub fn flag_duplicate_pqz(state: &mut PqzOwners, rows: &mut Vec<Value>) {
    let s = |v: &Value| v.as_str().unwrap_or_default().to_string();
    // a `register` stores its proof before its `UARegistered` (one transaction, one range): the hashes first
    for r in rows.iter() {
        let version = match r["event"].as_str() {
            Some("UARegistered") => 0,
            Some("UAPqzKeyAdded") => r["version"].as_u64().unwrap_or_default(),
            _ => continue,
        };
        if !r["pqz_key_hash"].is_null() {
            state
                .keys
                .insert((s(&r["ua"]), version), s(&r["pqz_key_hash"]));
        }
    }
    for r in rows.iter_mut() {
        if r["event"] != "UAPqzPopStored" || r["checked"] != 1 {
            continue;
        }
        let (ua, version) = (s(&r["ua"]), r["version"].as_u64().unwrap_or_default());
        let Some(hash) = state.keys.get(&(ua.clone(), version)).cloned() else {
            continue;
        };
        match state.owners.get(&hash) {
            Some(first) if *first != ua => {
                r["alert"] = json!(true);
                r["pqz_key_owned_twice"] = json!({"pqz_key_hash": hash, "uas": [first, ua]});
            }
            Some(_) => {}
            None => _ = state.owners.insert(hash, ua),
        }
    }
    rows.retain(|r| r["event"] != "UARegistered");
}

/// Group 3g: a PQZ key-version event into `v`, ids as `bytes32` hex. Feed rows: `UAPqzKeyCurrent` is "current version of a UA"
/// (`feed = "pqz_current"`; credits go to it from this log position on); a `UAPqzKeyAdded` is the UA's latest stored version, pending
/// until a `UAPqzKeyCurrent` of that version (`feed = "pqz_pending"`; KV-7's on-chain sign of a rotation: a version of another set's
/// length never becomes current here, the reader compares with the token's key length). The token's events carry `key_version`.
fn pqz_key_event(log: &Log, topic0: B256, v: &mut Value) -> bool {
    use IPqzToken as T;
    use IUARegistry as R;
    let h = |b: B256| json!(format!("{b:#x}"));
    if topic0 == R::UARegistered::SIGNATURE_HASH {
        let Ok(e) = log.log_decode::<R::UARegistered>() else {
            return false;
        };
        let e = e.inner.data;
        (v["event"], v["ua"], v["kind"]) = (json!("UARegistered"), h(e.ua), json!(e.kind));
        // version 0 of the PQZ key (`keyHashOf(0x0142, pqzKey)`), for the duplicate flag
        if let (false, Ok(Some(k))) = (
            e.attrs.pqzKey.is_empty(),
            scaas_ua::key_hash_of(0x0142, &e.attrs.pqzKey),
        ) {
            v["pqz_key_hash"] = h(B256::from(k));
        }
    } else if topic0 == R::UAPqzKeyAdded::SIGNATURE_HASH {
        let Ok(e) = log.log_decode::<R::UAPqzKeyAdded>() else {
            return false;
        };
        let e = e.inner.data;
        (v["event"], v["feed"], v["ua"], v["version"]) = (
            json!("UAPqzKeyAdded"),
            json!("pqz_pending"),
            h(e.ua),
            json!(e.version),
        );
        (v["pqz_key_hash"], v["pqz_pop_hash"]) = (h(e.pqzKeyHash), h(e.pqzPopHash));
    } else if topic0 == R::UAPqzPopStored::SIGNATURE_HASH {
        let Ok(e) = log.log_decode::<R::UAPqzPopStored>() else {
            return false;
        };
        let e = e.inner.data;
        (v["event"], v["ua"], v["version"], v["checked"]) = (
            json!("UAPqzPopStored"),
            h(e.ua),
            json!(e.version),
            json!(e.checkedPqzPop),
        );
    } else if topic0 == R::UAPqzKeyCurrent::SIGNATURE_HASH {
        let Ok(e) = log.log_decode::<R::UAPqzKeyCurrent>() else {
            return false;
        };
        let e = e.inner.data;
        (v["event"], v["feed"], v["ua"], v["version"]) = (
            json!("UAPqzKeyCurrent"),
            json!("pqz_current"),
            h(e.ua),
            json!(e.version),
        );
    } else if topic0 == T::Credited::SIGNATURE_HASH {
        let Ok(e) = log.log_decode::<T::Credited>() else {
            return false;
        };
        let e = e.inner.data;
        (v["event"], v["ua"], v["index"], v["key_version"]) = (
            json!("Credited"),
            h(e.ua),
            json!(e.index),
            json!(e.keyVersion),
        );
        v["entry_ref"] = h(e.entryRef);
    } else if topic0 == T::Debited::SIGNATURE_HASH {
        let Ok(e) = log.log_decode::<T::Debited>() else {
            return false;
        };
        let e = e.inner.data;
        (
            v["event"],
            v["ua"],
            v["key_version"],
            v["rolled"],
            v["floor"],
        ) = (
            json!("Debited"),
            h(e.ua),
            json!(e.keyVersion),
            json!(e.rolled),
            json!(e.floor),
        );
    } else if topic0 == T::PqzRolledOver::SIGNATURE_HASH {
        let Ok(e) = log.log_decode::<T::PqzRolledOver>() else {
            return false;
        };
        let e = e.inner.data;
        (v["event"], v["ua"], v["key_version"], v["rolled"]) = (
            json!("PqzRolledOver"),
            h(e.ua),
            json!(e.keyVersion),
            json!(e.rolled),
        );
    } else {
        return false;
    }
    true
}

/// Group 3f (spec §11.1): the topics of [`pqz_verifier_event`]: the PQZ verifier mode's events and the op events a `PqzVerified`
/// joins; group 3h: `ProofStoreSet` (never `PqzDebitProof`).
pub const PQZ_VERIFIER_TOPICS: [B256; 11] = [
    IPqzToken::PqzVerified::SIGNATURE_HASH,
    IPqzToken::PqzVerifierProposed::SIGNATURE_HASH,
    IPqzToken::PqzVerifierSet::SIGNATURE_HASH,
    IPqzToken::PqzVerifierCancelled::SIGNATURE_HASH,
    IPqzEvents::PqzVerifierRevoked::SIGNATURE_HASH,
    IPqzEvents::ConfidentialTransfer::SIGNATURE_HASH,
    IPqzEvents::ConfidentialTransferMulti::SIGNATURE_HASH,
    IPqzEvents::Unshielded::SIGNATURE_HASH,
    IPqzToken::ProofStoreSet::SIGNATURE_HASH,
    // round 3t (CTR-PQZ-0036): the verifier fee's proposal (an alert: the hostage notice, T29) and its change
    IPqzToken::VerifierFeeProposed::SIGNATURE_HASH,
    IPqzToken::VerifierFeeSet::SIGNATURE_HASH,
];

/// Group 3f: a PQZ verifier mode event or a confidential op event into `v`, ids as `bytes32` hex (never `from` / `to`, which the
/// client's ingest reads as addresses), `tx_index` the transaction's position in its block (the audit replay, Codex #10); an
/// `alert` on `PqzVerifierProposed` (with `eta`) and `PqzVerifierRevoked`. `false`: not one of them.
fn pqz_verifier_event(log: &Log, topic0: B256, v: &mut Value) -> bool {
    use IPqzEvents as C;
    use IPqzToken as P;
    let h = |w: B256| json!(format!("{w:#x}"));
    if topic0 == P::PqzVerified::SIGNATURE_HASH {
        let Ok(e) = log.log_decode::<P::PqzVerified>() else {
            return false;
        };
        let e = e.inner.data;
        (
            v["event"],
            v["statement_hash"],
            v["proof_hash"],
            v["verifier"],
            v["pqz_verifier_epoch"],
        ) = (
            json!("PqzVerified"),
            h(e.statementHash),
            h(e.proofHash),
            h(e.verifier),
            json!(e.pqzVerifierEpoch),
        );
    } else if topic0 == P::PqzVerifierProposed::SIGNATURE_HASH {
        let Ok(e) = log.log_decode::<P::PqzVerifierProposed>() else {
            return false;
        };
        let e = e.inner.data;
        (v["event"], v["current"], v["next"], v["eta"]) = (
            json!("PqzVerifierProposed"),
            h(e.current),
            h(e.next),
            json!(e.eta),
        );
    } else if topic0 == P::PqzVerifierSet::SIGNATURE_HASH {
        let Ok(e) = log.log_decode::<P::PqzVerifierSet>() else {
            return false;
        };
        let e = e.inner.data;
        (
            v["event"],
            v["previous"],
            v["next"],
            v["pqz_verifier_epoch"],
        ) = (
            json!("PqzVerifierSet"),
            h(e.previous),
            h(e.next),
            json!(e.pqzVerifierEpoch),
        );
    } else if topic0 == P::ProofStoreSet::SIGNATURE_HASH {
        // group 3h (spec §10): bit 24's change of what each later debit leaves in history; an alert (no PqzDebitProof is indexed)
        let Ok(e) = log.log_decode::<P::ProofStoreSet>() else {
            return false;
        };
        (v["event"], v["previous"], v["next"]) = (
            json!("ProofStoreSet"),
            json!(e.inner.data.previous),
            json!(e.inner.data.next),
        );
    } else if topic0 == P::VerifierFeeProposed::SIGNATURE_HASH {
        // round 3t (spec §10, T29): an increase proposed, confirmable from `eta`: an alert
        let Ok(e) = log.log_decode::<P::VerifierFeeProposed>() else {
            return false;
        };
        let e = e.inner.data;
        (v["event"], v["current"], v["next"], v["eta"]) = (
            json!("VerifierFeeProposed"),
            json!(e.current),
            json!(e.next),
            json!(e.eta),
        );
    } else if topic0 == P::VerifierFeeSet::SIGNATURE_HASH {
        // round 3t: the fee written; `previous == next` is the cancel of a pending increase (spec §7.1). Operator note (Fable
        // P3-6): a `ConfidentialTransfer*.fee` is the whole word, three payees; the split is in the pool moves of the transaction
        let Ok(e) = log.log_decode::<P::VerifierFeeSet>() else {
            return false;
        };
        (v["event"], v["previous"], v["next"]) = (
            json!("VerifierFeeSet"),
            json!(e.inner.data.previous),
            json!(e.inner.data.next),
        );
    } else if topic0 == P::PqzVerifierCancelled::SIGNATURE_HASH {
        let Ok(e) = log.log_decode::<P::PqzVerifierCancelled>() else {
            return false;
        };
        (v["event"], v["next"]) = (json!("PqzVerifierCancelled"), h(e.inner.data.next));
    } else if topic0 == C::PqzVerifierRevoked::SIGNATURE_HASH {
        let Ok(e) = log.log_decode::<C::PqzVerifierRevoked>() else {
            return false;
        };
        let e = e.inner.data;
        (v["event"], v["previous"], v["pqz_verifier_epoch"]) = (
            json!("PqzVerifierRevoked"),
            h(e.previous),
            json!(e.pqzVerifierEpoch),
        );
    } else if topic0 == C::ConfidentialTransfer::SIGNATURE_HASH {
        let Ok(e) = log.log_decode::<C::ConfidentialTransfer>() else {
            return false;
        };
        let e = e.inner.data;
        (
            v["event"],
            v["entry_ref"],
            v["from_ua"],
            v["to_ua"],
            v["beneficiary"],
        ) = (
            json!("ConfidentialTransfer"),
            h(e.entryRef),
            h(e.fromUA),
            h(e.toUA),
            h(e.beneficiary),
        );
        (v["fee"], v["send_counter"], v["blob"]) = (
            json!(e.fee.to_string()),
            json!(e.sendCounter),
            json!(format!("{:#x}", e.blob)),
        );
    } else if topic0 == C::ConfidentialTransferMulti::SIGNATURE_HASH {
        let Ok(e) = log.log_decode::<C::ConfidentialTransferMulti>() else {
            return false;
        };
        let e = e.inner.data;
        (
            v["event"],
            v["entry_ref"],
            v["from_ua"],
            v["beneficiary"],
            v["fee"],
        ) = (
            json!("ConfidentialTransferMulti"),
            h(e.entryRef),
            h(e.fromUA),
            h(e.beneficiary),
            json!(e.fee.to_string()),
        );
        (v["send_counter"], v["recipients"], v["mode"], v["blob"]) = (
            json!(e.sendCounter),
            json!(e
                .recipients
                .iter()
                .map(|r| format!("{r:#x}"))
                .collect::<Vec<_>>()),
            json!(e.mode),
            json!(format!("{:#x}", e.blob)),
        );
    } else if topic0 == C::Unshielded::SIGNATURE_HASH {
        let Ok(e) = log.log_decode::<C::Unshielded>() else {
            return false;
        };
        let e = e.inner.data;
        (v["event"], v["ua"], v["amount"], v["recipient"], v["blob"]) = (
            json!("Unshielded"),
            h(e.ua),
            json!(e.amount.to_string()),
            h(e.recipient),
            json!(format!("{:#x}", e.blob)),
        );
    } else {
        return false;
    }
    v["tx_index"] = json!(log.transaction_index);
    if matches!(
        v["event"].as_str(),
        Some(
            "PqzVerifierProposed" | "PqzVerifierRevoked" | "ProofStoreSet" | "VerifierFeeProposed"
        )
    ) {
        v["alert"] = json!(true);
    }
    true
}

/// Group 3f (spec §11.1, Codex #10): a `PqzVerified` gives `pqz_verified` (`statement_hash`, `proof_hash`, `verifier`, the epoch)
/// to the first later `ConfidentialTransfer`, `ConfidentialTransferMulti` or `Unshielded` of the same token in the same
/// transaction (a PQZ op is never batched: one per transaction); it is never a row of its own, and one without its op event
/// proves nothing (a failed op reverts it).
pub fn join_pqz_verified(mut events: Vec<Value>) -> Vec<Value> {
    let key = |v: &Value, k: &str| v[k].as_str().map(str::to_string);
    let at = |v: &Value| v["log_index"].as_u64().unwrap_or(0);
    const OPS: [&str; 3] = [
        "ConfidentialTransfer",
        "ConfidentialTransferMulti",
        "Unshielded",
    ];
    let verified: Vec<usize> = (0..events.len())
        .filter(|&i| events[i]["event"] == "PqzVerified")
        .collect();
    for i in verified {
        let p = events[i].clone();
        let j = (0..events.len())
            .filter(|&j| {
                let o = &events[j];
                OPS.iter().any(|e| o["event"] == *e)
                    && o["pqz_verified"].is_null()
                    && key(o, "tx_hash") == key(&p, "tx_hash")
                    && key(o, "contract") == key(&p, "contract")
                    && at(o) > at(&p)
            })
            .min_by_key(|&j| at(&events[j]));
        if let Some(j) = j {
            events[j]["pqz_verified"] = json!({"statement_hash": p["statement_hash"], "proof_hash": p["proof_hash"],
                "verifier": p["verifier"], "pqz_verifier_epoch": p["pqz_verifier_epoch"]});
        }
    }
    events.retain(|v| v["event"] != "PqzVerified");
    events
}

/// Group 3f: per `OFFCHAIN` token (its address, `0x` hex), the verifier state the indexer keeps across ranges.
pub type PqzHealth = std::collections::HashMap<String, Value>;

/// Group 3f (spec §11.1, C8): the health signal. Per token, from its rows in order: `pqz_last_verdict_at` (the block of the last
/// joined `PqzVerified`), `pqz_verifier_epoch` (the last verdict's, a transfer's or a revocation's) and `pqz_verifier_revoked`;
/// round 3t (CTR-PQZ-0036, spec §10): `pqz_verifier_fee`, the fee the last `VerifierFeeSet` wrote (`null` until one is seen);
/// stamped on the token's verified op rows and verifier rows, kept in `state` for the next range.
pub fn pqz_health(state: &mut PqzHealth, rows: &mut [Value]) {
    const KEYS: [&str; 4] = [
        "pqz_last_verdict_at",
        "pqz_verifier_epoch",
        "pqz_verifier_revoked",
        "pqz_verifier_fee",
    ];
    for r in rows.iter_mut() {
        let ev = r["event"].as_str().unwrap_or_default().to_string();
        let verified = !r["pqz_verified"].is_null();
        let (Some(c), true) = (
            r["contract"].as_str().map(str::to_string),
            verified || ev.starts_with("PqzVerifier") || ev.starts_with("VerifierFee"),
        ) else {
            continue;
        };
        // Fable E N-9: unknown until seen (this state lives in memory: after a restart a revoked verifier is never "not revoked")
        let s = state.entry(c).or_insert_with(|| json!({"pqz_last_verdict_at": null, "pqz_verifier_epoch": null, "pqz_verifier_revoked": null,
            "pqz_verifier_fee": null}));
        if verified {
            // a verdict was checked: its verifier was not revoked then
            (
                s["pqz_last_verdict_at"],
                s["pqz_verifier_epoch"],
                s["pqz_verifier_revoked"],
            ) = (
                r["block_number"].clone(),
                r["pqz_verified"]["pqz_verifier_epoch"].clone(),
                json!(false),
            );
        }
        match ev.as_str() {
            "PqzVerifierRevoked" => {
                (s["pqz_verifier_revoked"], s["pqz_verifier_epoch"]) =
                    (json!(true), r["pqz_verifier_epoch"].clone())
            }
            "PqzVerifierSet" => {
                (s["pqz_verifier_revoked"], s["pqz_verifier_epoch"]) =
                    (json!(false), r["pqz_verifier_epoch"].clone())
            }
            "VerifierFeeSet" => s["pqz_verifier_fee"] = r["next"].clone(),
            _ => {}
        }
        for k in KEYS {
            r[k] = s[k].clone();
        }
    }
}

/// The events an alert goes out on (regulated-kinds spec §7, M-08; asset-suite A2: a compromised `compliance` records fake
/// orders, so every record is shown).
/// Round 3s (spec 2026-11-10-token-lists.md §5.4): + `FeatureEnabled` and the restricting list edits (`DeniedSet` with `on`,
/// `AllowedSet` without), alerted in [`regulated_event`].
pub const ALERTS: [&str; 5] = [
    "OrderRecorded",
    "RelaxProposed",
    "AccountFrozen",
    "Paused",
    "FeatureEnabled",
];

/// The topics of [`regulated_event`]: the regulated kinds' §3.1 events and the governance events the indexer derives from.
pub const REGULATED_TOPICS: [B256; 14] = [
    IRegulatedToken::AccountFrozen::SIGNATURE_HASH,
    IRegulatedToken::AccountUnfrozen::SIGNATURE_HASH,
    IRegulatedToken::ForcedTransfer::SIGNATURE_HASH,
    IRegulatedToken::Paused::SIGNATURE_HASH,
    IRegulatedToken::Unpaused::SIGNATURE_HASH,
    IRegulatedToken::OrderRecorded::SIGNATURE_HASH,
    IRegulatedToken::OrderRevoked::SIGNATURE_HASH,
    IRegulatedToken::OperatorTransfer::SIGNATURE_HASH,
    IGovernance::RelaxProposed::SIGNATURE_HASH,
    IGovernance::FeatureDisabled::SIGNATURE_HASH,
    IGovernance::RoleRevoked::SIGNATURE_HASH,
    // round 3s (CTR-GOV-0024): the lists and the enable
    IGovernance::FeatureEnabled::SIGNATURE_HASH,
    IRegulatedToken::AllowedSet::SIGNATURE_HASH,
    IRegulatedToken::DeniedSet::SIGNATURE_HASH,
];

/// A regulated kind's event (spec §3.1) or a governance one into `v`, ids as `bytes32` hex but `from` / `to`, which the client's
/// ingest reads as addresses ([`put_id`]: a derived UA is `UA_POOL` with the id in `<k>_ua`); `alert` on [`ALERTS`]; `derived`
/// for what an event ends: `FeatureDisabled(5)` every freeze, `FeatureDisabled(10)` every record-backed freeze, `RoleRevoked`
/// the holder's bit. `false`: not one of them.
fn regulated_event(log: &Log, topic0: B256, v: &mut Value) -> bool {
    use IRegulatedToken as R;
    let h = |w: B256| json!(format!("{w:#x}"));
    if topic0 == R::AccountFrozen::SIGNATURE_HASH {
        let Ok(e) = log.log_decode::<R::AccountFrozen>() else {
            return false;
        };
        let e = e.inner.data;
        (
            v["event"],
            v["account"],
            v["ref"],
            v["record_id"],
            v["until"],
        ) = (
            json!("AccountFrozen"),
            h(e.account),
            h(e.r#ref),
            h(e.recordId),
            json!(e.until),
        );
    } else if topic0 == R::AccountUnfrozen::SIGNATURE_HASH {
        let Ok(e) = log.log_decode::<R::AccountUnfrozen>() else {
            return false;
        };
        let e = e.inner.data;
        (v["event"], v["account"], v["ref"]) = (json!("AccountUnfrozen"), h(e.account), h(e.r#ref));
    } else if topic0 == R::ForcedTransfer::SIGNATURE_HASH {
        let Ok(e) = log.log_decode::<R::ForcedTransfer>() else {
            return false;
        };
        let e = e.inner.data;
        (v["event"], v["record_id"], v["amount"]) = (
            json!("ForcedTransfer"),
            h(e.recordId),
            json!(e.amount.to_string()),
        );
        put_id(v, "from", e.from);
        put_id(v, "to", e.to);
    } else if topic0 == R::Paused::SIGNATURE_HASH {
        let Ok(e) = log.log_decode::<R::Paused>() else {
            return false;
        };
        let e = e.inner.data;
        (v["event"], v["ref"], v["until"]) = (json!("Paused"), h(e.r#ref), json!(e.until));
    } else if topic0 == R::Unpaused::SIGNATURE_HASH {
        let Ok(e) = log.log_decode::<R::Unpaused>() else {
            return false;
        };
        (v["event"], v["ref"]) = (json!("Unpaused"), h(e.inner.data.r#ref));
    } else if topic0 == R::OrderRecorded::SIGNATURE_HASH {
        let Ok(e) = log.log_decode::<R::OrderRecorded>() else {
            return false;
        };
        let e = e.inner.data;
        (
            v["event"],
            v["record_id"],
            v["order_id"],
            v["subject"],
            v["beneficiary"],
        ) = (
            json!("OrderRecorded"),
            h(e.recordId),
            h(e.orderId),
            h(e.subject),
            h(e.beneficiary),
        );
        (v["max_amount"], v["freeze_until"], v["document_hash"]) = (
            json!(e.maxAmount.to_string()),
            json!(e.freezeUntil),
            // PFS-0021: 0 is none given, never shown as a hash
            json!((!e.documentHash.is_zero()).then(|| h(e.documentHash))),
        );
    } else if topic0 == R::OrderRevoked::SIGNATURE_HASH {
        let Ok(e) = log.log_decode::<R::OrderRevoked>() else {
            return false;
        };
        let e = e.inner.data;
        (v["event"], v["record_id"], v["reason_ref"]) =
            (json!("OrderRevoked"), h(e.recordId), h(e.reasonRef));
    } else if topic0 == R::OperatorTransfer::SIGNATURE_HASH {
        let Ok(e) = log.log_decode::<R::OperatorTransfer>() else {
            return false;
        };
        let e = e.inner.data;
        (v["event"], v["amount"], v["ref"]) = (
            json!("OperatorTransfer"),
            json!(e.amount.to_string()),
            h(e.r#ref),
        );
        put_id(v, "from", e.from);
        put_id(v, "to", e.to);
    } else if topic0 == IGovernance::RelaxProposed::SIGNATURE_HASH {
        let Ok(e) = log.log_decode::<IGovernance::RelaxProposed>() else {
            return false;
        };
        let e = e.inner.data;
        (
            v["event"],
            v["bit"],
            v["account"],
            v["action"],
            v["proposer"],
            v["eta"],
        ) = (
            json!("RelaxProposed"),
            json!(e.bit),
            h(e.account),
            json!(e.action),
            h(e.proposer),
            json!(e.eta),
        );
    } else if topic0 == IGovernance::FeatureDisabled::SIGNATURE_HASH {
        let Ok(e) = log.log_decode::<IGovernance::FeatureDisabled>() else {
            return false;
        };
        let e = e.inner.data;
        (v["event"], v["bit"], v["by"]) = (json!("FeatureDisabled"), json!(e.bit), h(e.by));
        match e.bit {
            5 => v["derived"] = json!("every_freeze_ended"),
            10 => v["derived"] = json!("every_record_backed_freeze_ended"),
            28 => v["derived"] = json!("kyc_off"),
            _ => {}
        }
    } else if topic0 == IGovernance::FeatureEnabled::SIGNATURE_HASH {
        let Ok(e) = log.log_decode::<IGovernance::FeatureEnabled>() else {
            return false;
        };
        let e = e.inner.data;
        (v["event"], v["bit"], v["by"]) = (json!("FeatureEnabled"), json!(e.bit), h(e.by));
        match e.bit {
            8 => v["derived"] = json!("allow_list_on"),
            9 => v["derived"] = json!("deny_list_on"),
            28 => v["derived"] = json!("kyc_on"),
            _ => {}
        }
    } else if topic0 == R::AllowedSet::SIGNATURE_HASH || topic0 == R::DeniedSet::SIGNATURE_HASH {
        let allow = topic0 == R::AllowedSet::SIGNATURE_HASH;
        let (account, by, on) = if allow {
            let Ok(e) = log.log_decode::<R::AllowedSet>() else {
                return false;
            };
            (e.inner.data.account, e.inner.data.by, e.inner.data.on)
        } else {
            let Ok(e) = log.log_decode::<R::DeniedSet>() else {
                return false;
            };
            (e.inner.data.account, e.inner.data.by, e.inner.data.on)
        };
        (v["event"], v["account"], v["by"], v["on"]) = (
            json!(if allow { "AllowedSet" } else { "DeniedSet" }),
            h(account),
            h(by),
            json!(on),
        );
        if on != allow {
            v["alert"] = json!(true); // a restricting edit: denied, or taken off the allow list
        }
    } else if topic0 == IGovernance::RoleRevoked::SIGNATURE_HASH {
        let Ok(e) = log.log_decode::<IGovernance::RoleRevoked>() else {
            return false;
        };
        let e = e.inner.data;
        (
            v["event"],
            v["bit"],
            v["account"],
            v["sender"],
            v["derived"],
        ) = (
            json!("RoleRevoked"),
            json!(e.bit),
            h(e.account),
            h(e.sender),
            json!("holder_lost_bit"),
        );
    } else {
        return false;
    }
    if v["event"].as_str().is_some_and(|e| ALERTS.contains(&e)) {
        v["alert"] = json!(true);
    }
    true
}

/// CTR-MTX-0026 / -0027 indexer join, one rule for every family (T17, controller ruling 2026-10-28, owner may override).
/// Each family's decoder emits, next to `PaymentSettled`, `PaymentMeta` (`contract` = the token, `entry_ref` = the
/// payId, `meta` hex, `from` when the event names it) and `RelayFeePaid` (`contract` = the router, `entry_ref` = `ref`,
/// `token`, `from` = the payer, `to` = the payee, `amount`, `target`). Only the expected token's `PaymentSettled`
/// proves a payment, and nothing joins by `entry_ref` alone (a 0-amount or fake-token event with the same id joins
/// nothing):
/// - a `PaymentMeta` gives its `meta` to the first later `PaymentSettled` of the same token in the same transaction
///   with the same `entry_ref` (and `from`, when the meta event has one);
/// - a `RelayFeePaid` gives `relay_target` / `relay_payee` to the `PaymentSettled` of its `token` in the same
///   transaction with the same `(from, entry_ref)` and `amount`, paid to the payee or to the router (open mode).
///
/// A `PaymentMeta` or `RelayFeePaid` without its `PaymentSettled` proves nothing (not paid) and neither is ever sent
/// as a row of its own: ExternalPull's `chain_event_ingest` knows `PaymentSettled`, `MetaTransactionExecuted`, `Transfer`, and
/// reads the new fields only as fields.
pub fn join_pay_events(mut events: Vec<Value>) -> Vec<Value> {
    let key = |v: &Value, k: &str| v[k].as_str().map(str::to_string);
    let at = |v: &Value| v["log_index"].as_u64().unwrap_or(0);
    let of = |events: &[Value], e: &str| {
        events
            .iter()
            .enumerate()
            .filter(|(_, v)| v["event"] == e)
            .map(|(i, _)| i)
            .collect::<Vec<_>>()
    };
    let (settled, metas, fees) = (
        of(&events, "PaymentSettled"),
        of(&events, "PaymentMeta"),
        of(&events, "RelayFeePaid"),
    );
    let mut taken = vec![false; events.len()];
    for i in metas {
        let m = events[i].clone();
        let j = settled
            .iter()
            .copied()
            .filter(|&j| {
                let p = &events[j];
                !taken[j]
                    && key(p, "tx_hash") == key(&m, "tx_hash")
                    && key(p, "contract") == key(&m, "contract")
                    && key(p, "entry_ref") == key(&m, "entry_ref")
                    && at(p) > at(&m)
                    && (m["from"].is_null() || who(p, "from") == who(&m, "from"))
            })
            .min_by_key(|&j| at(&events[j]));
        if let Some(j) = j {
            taken[j] = true;
            // EVM: the named fields (spec §3.2); the non-EVM families' decoders keep `meta` hex until their round (spec §8)
            for k in ["meta", "pay_no", "meta_save", "meta_schema", "meta_body"]
                .into_iter()
                .filter(|k| !m[*k].is_null())
            {
                events[j][k] = m[k].clone();
            }
        }
    }
    // spec §5.4: a `PaymentTaxed` joins the `PaymentSettled` before it of the same token, transaction, `entryRef`, `from` and payee;
    // the row then carries `tax`, `tax_mode`, `tax_recipient`, `net = amount - tax`, `withheld_by = from`
    let taxes = of(&events, "PaymentTaxed");
    let mut taxed = vec![false; events.len()];
    for i in taxes {
        let t = events[i].clone();
        let j = settled
            .iter()
            .copied()
            .filter(|&j| {
                let p = &events[j];
                !taxed[j]
                    && key(p, "tx_hash") == key(&t, "tx_hash")
                    && key(p, "contract") == key(&t, "contract")
                    && key(p, "entry_ref") == key(&t, "entry_ref")
                    && at(p) < at(&t)
                    && who(p, "from") == who(&t, "from")
                    && who(p, "to") == who(&t, "to")
            })
            .max_by_key(|&j| at(&events[j]));
        if let Some(j) = j {
            taxed[j] = true;
            let amount = events[j]["amount"]
                .as_str()
                .and_then(|a| a.parse::<alloy::primitives::U256>().ok())
                .unwrap_or_default();
            let tax = t["tax"]
                .as_str()
                .and_then(|a| a.parse::<alloy::primitives::U256>().ok())
                .unwrap_or_default();
            events[j]["tax"] = t["tax"].clone();
            events[j]["tax_mode"] = t["tax_mode"].clone();
            events[j]["tax_recipient"] = t["tax_recipient"].clone();
            events[j]["net"] = json!(amount.saturating_sub(tax).to_string());
            events[j]["withheld_by"] = events[j]["from"].clone();
        }
    }
    for i in fees {
        let f = events[i].clone();
        if let Some(&j) = settled.iter().find(|&&j| {
            let p = &events[j];
            p["relay_payee"].is_null()
                && key(p, "tx_hash") == key(&f, "tx_hash")
                && key(p, "contract") == key(&f, "token")
                && key(p, "entry_ref") == key(&f, "entry_ref")
                && who(p, "from") == who(&f, "from")
                && key(p, "amount") == key(&f, "amount")
                && (who(p, "to") == who(&f, "to") || who(p, "to") == key(&f, "contract"))
        }) {
            events[j]["relay_target"] = f["target"].clone();
            events[j]["relay_payee"] = f["to"].clone();
            if !f["to_ua"].is_null() {
                events[j]["relay_payee_ua"] = f["to_ua"].clone();
            }
        }
    }
    events.retain(|v| {
        v["event"] != "PaymentMeta" && v["event"] != "RelayFeePaid" && v["event"] != "PaymentTaxed"
    });
    events
}

/// The token events the indexer reads (the UA ledger's `UAPaymentSettled` / `UAMetaTransactionExecuted` too; with a
/// router, its `RelayFeePaid`), decoded and joined.
pub fn pay_filter(from: u64, to: u64, mut addrs: Vec<Address>, router: Option<Address>) -> Filter {
    pay_filter_with(from, to, &mut addrs, router, &[])
}

/// [`pay_filter`] with every generation of the chain's registry line (`ua_registries`), whose `UARegistered` and PQZ
/// key-version events ([`PQZ_KEY_TOPICS`]) it reads too (CTR-UA-0065).
pub fn pay_filter_with(
    from: u64,
    to: u64,
    addrs: &mut Vec<Address>,
    router: Option<Address>,
    registries: &[Address],
) -> Filter {
    addrs.extend(router);
    addrs.extend(registries);
    let mut topics = vec![
        IToken::PaymentSettled::SIGNATURE_HASH,
        IToken::MetaTransactionExecuted::SIGNATURE_HASH,
        IToken::PaymentMeta::SIGNATURE_HASH,
        crate::abi::IRegulatedToken::PaymentTaxed::SIGNATURE_HASH,
        IRelayFeeRouter::RelayFeePaid::SIGNATURE_HASH,
        IUALedger::UAPaymentSettled::SIGNATURE_HASH,
        IUALedger::UAMetaTransactionExecuted::SIGNATURE_HASH,
    ];
    topics.extend(REGULATED_TOPICS);
    topics.extend(PQZ_KEY_TOPICS);
    topics.extend(PQZ_VERIFIER_TOPICS);
    Filter::new()
        .from_block(from)
        .to_block(to)
        .address(addrs.clone())
        .event_signature(topics)
}

/// `pay_filter`'s logs ⇒ ExternalPull's events: a `RelayFeePaid` only from the router, a token event only from a token.
pub fn pay_events(logs: &[Log], router: Option<Address>) -> Vec<Value> {
    let rf = IRelayFeeRouter::RelayFeePaid::SIGNATURE_HASH;
    let ours = |l: &&Log| (l.topic0() == Some(&rf)) == (Some(l.address()) == router);
    join_pqz_verified(join_pay_events(
        logs.iter().filter(ours).filter_map(encode_event).collect(),
    ))
}

/// Cặp (token, ví nhận) đã duyệt; ExternalPull gửi dạng chuẩn, cặp nào không parse được thì bỏ.
pub fn receiving_pairs(nc: &crate::external_pull::NodeConfig) -> Vec<(Address, Address)> {
    nc.receiving_addresses
        .iter()
        .filter_map(|r| Some((r.token.parse().ok()?, r.address.parse().ok()?)))
        .collect()
}

/// Drift A (R56): chỉ giữ `Transfer` của đúng token tới đúng ví nhận của token đó.
pub fn inbound(events: Vec<Value>, pairs: &[(Address, Address)]) -> Vec<Value> {
    let key = |v: &Value, k: &str| v[k].as_str().and_then(|s| s.parse::<Address>().ok());
    events
        .into_iter()
        .filter(|v| v["event"] == "Transfer")
        .filter(|v| matches!((key(v, "contract"), key(v, "to")), (Some(c), Some(t)) if pairs.contains(&(c, t))))
        .collect()
}

const DRIFT_ERR_BACKOFF: Duration = Duration::from_secs(300);

/// Vòng indexer. Drift C chạy TRONG vòng này, giữa hai bước ingest: cursor đứng yên trong lúc đọc số dư nên
/// `height == indexed_block` luôn đúng (review S1-2: task riêng đua với indexer và có thể không bao giờ ghi được).
pub async fn run(
    chain: Arc<Chain>,
    external_pull: ExternalPull,
    poll: Duration,
    chain_key: String,
    router: Option<Address>,
    line: Line,
    store: crate::store::Store,
) {
    let mut drift_due = std::time::Instant::now();
    let (mut health, mut owners) = (PqzHealth::default(), PqzOwners::default());
    loop {
        match step_health(
            &chain,
            &external_pull,
            router,
            &line,
            &mut health,
            &mut owners,
            Some((&*store, &chain_key)),
        )
        .await
        {
            Ok(true) => continue, // còn tồn đọng: đi tiếp ngay
            Ok(false) => {}
            Err(e) => warn!(chain = chain.number, "indexer: {e:#}"),
        }
        if std::time::Instant::now() >= drift_due {
            match crate::drift::step(&chain, &external_pull, &chain_key).await {
                Ok(true) => drift_due = std::time::Instant::now() + crate::drift::EVERY,
                Ok(false) => warn!(
                    chain = chain.number,
                    "drift: cursor moved under the balance read; retrying"
                ),
                Err(e) => {
                    warn!(chain = chain.number, "drift: {e:#}");
                    drift_due = std::time::Instant::now() + DRIFT_ERR_BACKOFF; // không dội RPC/ExternalPull mỗi vòng poll
                }
            }
        }
        tokio::time::sleep(poll).await;
    }
}

/// Một vòng: đọc cursor + token từ ExternalPull, tính vùng final, kiểm quorum, gửi. `true` = đã tiến.
pub async fn step(
    chain: &Chain,
    external_pull: &ExternalPull,
    router: Option<Address>,
) -> anyhow::Result<bool> {
    step_with(chain, external_pull, router, &Line::default()).await
}

/// [`step`] reading the registry line's events too (group 3g, CTR-UA-0065).
pub async fn step_with(
    chain: &Chain,
    external_pull: &ExternalPull,
    router: Option<Address>,
    line: &Line,
) -> anyhow::Result<bool> {
    step_health(
        chain,
        external_pull,
        router,
        line,
        &mut PqzHealth::default(),
        &mut PqzOwners::default(),
        None,
    )
    .await
}

/// The auditor list's and the entries' events the index reads (ABS-0012); every entry event names its `entryRef` first. A pool
/// payout's record of the token's auditor is not read: its events belong to the pool jobs. `SecondAuditorNamed` (SAU-0034) names a second
/// auditor first and its `ref` second, a pool payout's too.
fn auditor_topics() -> Vec<B256> {
    use crate::abi::{IAuditorList as L, IPqzEvents as C, IPqzTaxEvents, IZetherTaxEvents};
    vec![
        L::AuditorEnrolled::SIGNATURE_HASH,
        L::AuditorEnabled::SIGNATURE_HASH,
        L::AuditorDisabled::SIGNATURE_HASH,
        L::UaAuditorSet::SIGNATURE_HASH,
        L::UaAuditorGroupSet::SIGNATURE_HASH,
        L::GroupAuditorSet::SIGNATURE_HASH,
        C::ConfidentialTransfer::SIGNATURE_HASH,
        C::ConfidentialTransferMulti::SIGNATURE_HASH,
        IPqzTaxEvents::ConfidentialPaymentTaxed::SIGNATURE_HASH,
        IZetherTaxEvents::ConfidentialPaymentTaxed::SIGNATURE_HASH,
        crate::abi::ISecondAuditor::SecondAuditorNamed::SIGNATURE_HASH,
    ]
}

/// The change a list or an assignment event makes; `None`: an entry's event, or one that does not decode.
fn auditor_change(log: &Log) -> Option<AuditorChange> {
    use crate::abi::IAuditorList as L;
    let t = *log.topic0()?;
    Some(if t == L::AuditorEnrolled::SIGNATURE_HASH {
        let e = log.log_decode::<L::AuditorEnrolled>().ok()?.inner.data;
        AuditorChange::Listed(e.auditor.0, Some(e.eta))
    } else if t == L::AuditorEnabled::SIGNATURE_HASH {
        let e = log.log_decode::<L::AuditorEnabled>().ok()?.inner.data;
        AuditorChange::Listed(e.auditor.0, Some(e.eta))
    } else if t == L::AuditorDisabled::SIGNATURE_HASH {
        let e = log.log_decode::<L::AuditorDisabled>().ok()?.inner.data;
        AuditorChange::Listed(e.auditor.0, None)
    } else if t == L::UaAuditorSet::SIGNATURE_HASH {
        let e = log.log_decode::<L::UaAuditorSet>().ok()?.inner.data;
        AuditorChange::UaAuditor(e.ua.0, e.auditor.0)
    } else if t == L::UaAuditorGroupSet::SIGNATURE_HASH {
        let e = log.log_decode::<L::UaAuditorGroupSet>().ok()?.inner.data;
        AuditorChange::UaGroup(e.ua.0, e.group)
    } else if t == L::GroupAuditorSet::SIGNATURE_HASH {
        let e = log.log_decode::<L::GroupAuditorSet>().ok()?.inner.data;
        AuditorChange::GroupAuditor(e.group, e.auditor.0)
    } else {
        return None;
    })
}

/// `token`'s view `call` on `p` at block `state`, by its hash. `None`, the token's own answer: a revert ("no such view"), a halt within
/// [`VIEW_GAS`], bytes that do not decode. Only the endpoint's failure is an error: it stops the range, which is read again.
async fn auditor_view<C: SolCall>(
    p: &DynProvider,
    state: B256,
    token: Address,
    call: C,
) -> anyhow::Result<Option<C::Return>> {
    let tx = TransactionRequest::default()
        .with_to(token)
        .with_input(call.abi_encode())
        .with_gas_limit(VIEW_GAS);
    match p.call(tx).block(at_hash(state)).await {
        Ok(b) => Ok(C::abi_decode_returns(&b).ok()),
        Err(e) => match scaas_rpc::evm::classify(&e) {
            SimError::Revert(_) => Ok(None),
            SimError::Transport(e) if halted(&e) => Ok(None),
            SimError::Transport(e) => Err(anyhow::anyhow!("the entry's auditor: {e}")),
        },
    }
}

/// `auditorList` of `PqzStorage` and of `ZetherStorage` (ABS-0008: the token was created with bit 32; clearing the bit later does not
/// clear it, and no view gives it): the namespace's slot 0 and the byte in it, the contracts' layout pin.
const AUDITOR_LIST: [(B256, usize); 2] = [
    (
        b256!("0xda865ec17214f25b93cdb133d719c79392c290a4b9089fd0bba156256c521500"),
        30,
    ),
    (
        b256!("0xd1eef6cbeb7b383e0a92b3cb723053d5c39c76707d89da6b14ff91b83198ce00"),
        26,
    ),
];

/// The canonical block of hash `h` (EIP-1898): an endpoint where it no longer is refuses the read.
fn at_hash(h: B256) -> BlockId {
    BlockId::Hash(RpcBlockHash {
        block_hash: h,
        require_canonical: Some(true),
    })
}

/// SAU-0038, the first guard: the two second-auditor words of an entry, read before anything else of it. `None`: the token did not give
/// them, and nobody reads the entry as one without a second auditor.
async fn second_auditor_words(
    p: &DynProvider,
    state: B256,
    token: Address,
    entry_ref: B256,
) -> anyhow::Result<Option<crate::abi::ISecondAuditor::SecondAuditorWords>> {
    let of = crate::abi::ISecondAuditor::secondAuditorOfCall { r#ref: entry_ref };
    let words = auditor_view(p, state, token, of).await?;
    if words.is_none() {
        tracing::warn!("{token:#x} entry {entry_ref:#x}: no second-auditor words: not indexed");
    }
    Ok(words)
}

/// The row of `SecondAuditorNamed`'s `entry_ref`, from the record in state (SAU-0034); `None`: no such record, or another second auditor's.
async fn second_entry(
    p: &DynProvider,
    state: B256,
    token: Address,
    (ua, entry_ref): (B256, B256),
    at: (i64, i64),
) -> anyhow::Result<Option<SecondAuditorEntry>> {
    let words = second_auditor_words(p, state, token, entry_ref).await?;
    let Some(r) = words.filter(|r| r.secondAuditorUA == ua && !ua.is_zero()) else {
        return Ok(None);
    };
    let Ok(idx) = r.index.try_into() else {
        warn!(
            "{token:#x} entry {entry_ref:#x}: its place {} is none: not indexed",
            r.index
        );
        return Ok(None);
    };
    Ok(Some(SecondAuditorEntry {
        second_auditor: ua.to_vec(),
        block: at.0,
        log_index: at.1,
        entry_ref: entry_ref.to_vec(),
        idx,
        state_copy: r.stateCopy,
        pool: r.pool,
        legs: r.legs.into(),
        form: r.form.into(),
    }))
}

/// Entry `entry_ref`'s auditor and flag from the token's views at block `state` (ABS-0008): the record in state, never the current
/// auditor. `None`: no auditor recorded, a contract without the views, or a payment with a second auditor that carries no copy of
/// the token's auditor (SAU-0038). The record never changes once written.
async fn entry_auditor(
    p: &DynProvider,
    state: B256,
    token: Address,
    entry_ref: B256,
    at: (i64, i64),
) -> anyhow::Result<Option<AuditorEntry>> {
    use crate::abi::IAuditorList as L;
    let entry = entry_ref;
    match second_auditor_words(p, state, token, entry).await? {
        Some(w) if w.secondAuditorUA.is_zero() || w.stateCopy => {}
        _ => return Ok(None),
    }
    let ua = auditor_view(p, state, token, L::entryAuditorUACall { entryRef: entry }).await?;
    let meta = auditor_view(p, state, token, L::entryAuditorMetaCall { entryRef: entry }).await?;
    let (Some(ua), Some(meta)) = (ua, meta) else {
        warn!("{token:#x} entry {entry:#x}: no auditor words: not indexed");
        return Ok(None);
    };
    let recorded = !ua.is_zero() || meta.shared || meta.auditorCheck != 0 || meta.epoch != 0;
    if !recorded {
        // ABS-0008: on a token created with bit 32 `AUDITOR` two empty words are an entry without an auditor
        // (a token has one family's namespace, the other's word is 0)
        for (slot, byte) in AUDITOR_LIST {
            let w = p.get_storage_at(token, slot.into());
            let w = w.block_id(at_hash(state)).await?;
            if w.byte(byte) != 0 {
                return Ok(None);
            }
        }
    }
    let shared = L::auditorUAOfCall { entryRef: entry };
    let auditor = if !ua.is_zero() {
        ua
    } else if let Some(a) = auditor_view(p, state, token, shared).await? {
        a
    } else {
        // Zether answers the key: its UA is `ZetherTypes.toUA`
        let key = auditor_view(p, state, token, L::auditorKeyOfCall { entryRef: entry }).await?;
        match key {
            Some(k) if k.is_empty() => B256::ZERO,
            Some(k) => crate::guard::zether_ua(&k),
            None => {
                warn!("{token:#x} entry {entry:#x}: its shared auditor not told: not indexed");
                B256::ZERO
            }
        }
    };
    Ok((!auditor.is_zero()).then(|| AuditorEntry {
        auditor: auditor.to_vec(),
        block: at.0,
        log_index: at.1,
        entry_ref: entry_ref.to_vec(),
        shared: meta.shared,
        auditor_check: meta.auditorCheck.into(),
        epoch: meta.epoch.into(),
        recorded,
    }))
}

/// ABS-0012: the auditor index of blocks `from..=to` of every registered token. One read of the first endpoint, never failed over
/// (ARCH-POS-0015): the logs, and each entry's record at block `state` (by its hash, at or after `to`: a node drops an old block's
/// state, and a record never changes). `hash` is the one the quorum agreed on for block `agreed`, `to` or a later one; when it has
/// another at the end, or a read fails, nothing is written and the range is read again.
// ponytail: 3 to 5 reads an entry, one after the other; a multicall when a range holds thousands of entries
async fn index_auditors(
    chain: &Chain,
    (store, chain_key): (&dyn Backend, &str),
    tokens: &[Address],
    (from, to): (u64, u64),
    (agreed, hash): (u64, B256),
    state: B256,
) -> anyhow::Result<()> {
    let p = chain.primary();
    let f = Filter::new()
        .from_block(from)
        .to_block(to)
        .address(tokens.to_vec())
        .event_signature(auditor_topics());
    let mut rows: Vec<(Vec<u8>, AuditorRows)> = tokens
        .iter()
        .map(|t| (t.to_vec(), AuditorRows::default()))
        .collect();
    for l in p.get_logs(&f).await? {
        let (Some(i), Some(block), Some(log)) = (
            tokens.iter().position(|t| *t == l.address()),
            l.block_number.and_then(|b| i64::try_from(b).ok()),
            l.log_index.and_then(|b| i64::try_from(b).ok()),
        ) else {
            continue;
        };
        if let Some(c) = auditor_change(&l) {
            rows[i].1.changes.push((block, log, c));
        } else if l.topic0()
            == Some(&crate::abi::ISecondAuditor::SecondAuditorNamed::SIGNATURE_HASH)
        {
            if let [_, ua, r] = *l.topics() {
                let e = second_entry(p, state, l.address(), (ua, r), (block, log)).await?;
                rows[i].1.second.extend(e);
            }
        } else if let Some(r) = l.topics().get(1) {
            let e = entry_auditor(p, state, l.address(), *r, (block, log)).await?;
            rows[i].1.entries.extend(e);
        }
    }
    anyhow::ensure!(
        Chain::block_hash(p, agreed).await == Some(hash),
        "block {agreed} is no longer {hash:#x}"
    );
    store
        .index_auditors(chain_key, from.try_into()?, to.try_into()?, &rows)
        .await?;
    Ok(())
}

/// ABS-0012: the auditor index up to the agreed block, for a feed about to deliver from `from` on. The index has a place of its own,
/// each token's line: a read that failed is made again from there, at most [`MAX_SPAN`] blocks a round, and the feed never waits for
/// it. A token's first range, or one set back below the line's end, first moves the line's end to just before it, so what was not
/// read (again) is never answered as read.
async fn follow_auditors(
    chain: &Chain,
    (store, chain_key): (&dyn Backend, &str),
    tokens: &[Address],
    from: u64,
    agreed: (u64, B256),
    state: B256,
) -> anyhow::Result<()> {
    let mut next = vec![];
    for t in tokens {
        let first = i64::try_from(from)?;
        let at = match store.auditor_line(chain_key, &t[..]).await? {
            Some((_, to)) if to < first => to + 1,
            _ => {
                let none = [(t.to_vec(), AuditorRows::default())];
                store
                    .index_auditors(chain_key, first, first - 1, &none)
                    .await?;
                first
            }
        };
        next.push((u64::try_from(at)?, *t));
    }
    let start = next.iter().map(|n| n.0).min().unwrap_or(from);
    let end = agreed.0.min(start.saturating_add(MAX_SPAN - 1));
    let due: Vec<Address> = next.iter().filter(|n| n.0 <= end).map(|n| n.1).collect();
    index_auditors(chain, (store, chain_key), &due, (start, end), agreed, state).await
}

/// [`step_with`] keeping the PQZ verifier state (group 3f, [`pqz_health`]) and the line's PQZ key owners ([`flag_duplicate_pqz`])
/// across ranges, and with `store` the auditor index of this chain key ([`index_auditors`]).
pub async fn step_health(
    chain: &Chain,
    external_pull: &ExternalPull,
    router: Option<Address>,
    line: &Line,
    health: &mut PqzHealth,
    owners: &mut PqzOwners,
    store: Option<(&dyn Backend, &str)>,
) -> anyhow::Result<bool> {
    let nc = external_pull.node_config(chain.number, None).await?;
    // Không token nào đăng ký: không ai lọc được vùng này ⇒ giữ con trỏ (recipe M1), đọc lại khi có token.
    let addrs: Vec<Address> = nc
        .tokens
        .iter()
        .filter_map(crate::external_pull::TokenCfg::evm)
        .collect();
    if addrs.is_empty() {
        return Ok(false);
    }
    let mode = if nc.finality_mode == "tag" {
        Mode::Tag
    } else {
        Mode::Depth(nc.finality_depth)
    };
    let latest = chain.primary().get_block_number().await?;
    chain.saw_block(latest); // Fable recheck 3 R3-1: the first endpoint's head feeds the chain's shared head
    let finalized = if mode == Mode::Tag {
        chain.finalized_number().await?
    } else {
        None
    };
    let Some(safe) = safe_head(&mode, latest, finalized) else {
        return Ok(false);
    };
    let Some((from, to)) = next_range(nc.indexed_block, safe, MAX_SPAN) else {
        return Ok(false);
    };
    let Some(hash) = Chain::block_hash(chain.primary(), to).await else {
        return Ok(false);
    };
    let mut others = Vec::new();
    for p in chain.others() {
        others.push(Chain::block_hash(p, to).await);
    }
    if !quorum_ok(hash, &others, nc.finality_quorum) {
        warn!(
            chain = chain.number,
            block = to,
            "quorum not reached; not advancing"
        );
        return Ok(false);
    }
    if let Some(s) = store {
        // while the feed catches up `to` is an old block: the records are read at the newest final one
        let state = if safe == to {
            Some(hash)
        } else {
            Chain::block_hash(chain.primary(), safe).await
        };
        let done = match state {
            Some(state) => follow_auditors(chain, s, &addrs, from, (to, hash), state).await,
            None => Err(anyhow::anyhow!("block {safe}: no hash")),
        };
        // an aid beside the feed: its failure stops no payment
        if let Err(e) = done {
            warn!(chain = chain.number, "auditor index, read again: {e:#}");
        }
    }
    let mut events = pqz_key_origin(
        pay_events(
            &chain
                .primary()
                .get_logs(&pay_filter_with(
                    from,
                    to,
                    &mut addrs.clone(),
                    router,
                    &line.all,
                ))
                .await?,
            router,
        ),
        line,
    );
    flag_duplicate_pqz(owners, &mut events);
    let pairs = receiving_pairs(&nc);
    if !pairs.is_empty() {
        let tokens: Vec<Address> = pairs.iter().map(|p| p.0).collect();
        let wallets: Vec<B256> = pairs.iter().map(|p| p.1.into_word()).collect();
        let f = Filter::new()
            .from_block(from)
            .to_block(to)
            .address(tokens)
            .event_signature(IToken::Transfer::SIGNATURE_HASH)
            .topic2(wallets);
        let logs = chain.primary().get_logs(&f).await?;
        events.extend(inbound(
            logs.iter().filter_map(encode_event).collect(),
            &pairs,
        ));
    }
    pqz_health(health, &mut events);
    for e in events.iter().filter(|e| e["alert"] == true) {
        warn!(chain = chain.number, alert = %e["event"], contract = %e["contract"], tx = %e["tx_hash"], "alert: {e}");
    }
    let r = external_pull
        .ingest(chain.number, from, to, &format!("{hash:#x}"), &events)
        .await?;
    info!(
        chain = chain.number,
        from,
        to,
        created = r.created,
        "ingested"
    );
    Ok(r.indexed_block >= to)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy::primitives::{keccak256, Address, LogData, B256, U256};

    fn log_of(data: LogData) -> Log {
        Log {
            inner: alloy::primitives::Log {
                address: Address::repeat_byte(9),
                data,
            },
            block_hash: Some(B256::repeat_byte(0xb)),
            block_number: Some(5),
            transaction_hash: Some(B256::repeat_byte(0xe)),
            log_index: Some(2),
            ..Default::default()
        }
    }

    #[test]
    fn payment_settled_is_encoded_for_external_pull() {
        let ev = IToken::PaymentSettled {
            from: Address::repeat_byte(1),
            to: Address::repeat_byte(2),
            amount: U256::from(250u64),
            feeAmount: U256::ZERO,
            feeRecipient: Address::repeat_byte(3),
            entryRef: B256::repeat_byte(4),
        };
        let v = encode_event(&log_of(ev.encode_log_data())).unwrap();
        assert_eq!(v["event"], "PaymentSettled");
        assert_eq!(v["amount"], "250");
        assert_eq!(v["entry_ref"], format!("{:#x}", B256::repeat_byte(4)));
        assert_eq!(v["log_index"], 2);
        assert_eq!(v["contract"], format!("{:#x}", Address::repeat_byte(9)));
    }

    #[test]
    fn executed_carries_the_digest() {
        let ev = IToken::MetaTransactionExecuted {
            from: Address::repeat_byte(1),
            relayer: Address::repeat_byte(2),
            batch: U256::from(7u64),
            nonce: U256::ZERO,
            digest: B256::repeat_byte(5),
            feeRecipient: Address::repeat_byte(2),
            fee: U256::ZERO,
        };
        let v = encode_event(&log_of(ev.encode_log_data())).unwrap();
        assert_eq!(v["event"], "MetaTransactionExecuted");
        assert_eq!(v["digest"], format!("{:#x}", B256::repeat_byte(5)));
        assert_eq!(v["batch"], "7");
    }

    #[test]
    fn transfers_are_kept_only_to_the_receiving_wallet_of_that_token() {
        let (token, shop) = (Address::repeat_byte(9), Address::repeat_byte(0x5a));
        let ev = |to: Address| {
            let t = IToken::Transfer {
                from: Address::repeat_byte(7),
                to,
                value: U256::from(5u64),
            };
            encode_event(&log_of(t.encode_log_data())).unwrap()
        };
        let v = ev(shop);
        assert_eq!(
            (v["event"].as_str(), v["amount"].as_str()),
            (Some("Transfer"), Some("5"))
        );
        assert_eq!(v["to"], format!("{shop:#x}"));
        let kept = inbound(
            vec![ev(shop), ev(Address::repeat_byte(1))],
            &[(token, shop)],
        );
        assert_eq!(kept.len(), 1);
        assert!(
            inbound(vec![ev(shop)], &[(Address::repeat_byte(8), shop)]).is_empty(),
            "other token's wallet"
        );
        let nc: crate::external_pull::NodeConfig = serde_json::from_value(json!({
            "finality_mode": "depth", "finality_depth": 1, "finality_quorum": 1, "indexed_block": 0,
            "journal_max_nonce": null, "tokens": [],
            "receiving_addresses": [{"token": format!("{token:#x}"), "address": format!("{shop:#x}")},
                                    {"token": "CABC", "address": "GXYZ"}]})).unwrap();
        assert_eq!(
            receiving_pairs(&nc),
            vec![(token, shop)],
            "non-EVM forms are skipped, not fatal"
        );
    }

    #[test]
    fn pending_or_foreign_logs_are_dropped() {
        let ev = IToken::PaymentSettled {
            from: Address::ZERO,
            to: Address::ZERO,
            amount: U256::ZERO,
            feeAmount: U256::ZERO,
            feeRecipient: Address::ZERO,
            entryRef: B256::ZERO,
        };
        let mut pending = log_of(ev.encode_log_data());
        pending.block_number = None;
        assert!(encode_event(&pending).is_none());
        let foreign = log_of(LogData::new_unchecked(
            vec![B256::repeat_byte(7)],
            Default::default(),
        ));
        assert!(encode_event(&foreign).is_none());
    }

    /// Round 3s (spec 2026-11-10-token-lists.md §5.4): `FeatureEnabled` alerts and names the bit's derived state (8
    /// `allow_list_on`, 9 `deny_list_on`, 28 `kyc_on`), `FeatureDisabled(28)` `kyc_off`; a restricting list edit
    /// (`DeniedSet` on, `AllowedSet` off) alerts, the reverse edits do not.
    #[test]
    fn lists_and_enable_rows() {
        use crate::abi::{IGovernance as G, IRegulatedToken as R};
        let (a, r) = (B256::repeat_byte(0xa1), B256::repeat_byte(0x7e));
        let enc = |d: LogData| {
            pay_events(&[log_of(d)], None)
                .pop()
                .unwrap_or_else(|| panic!("not read"))
        };
        for (bit, d) in [(8u8, "allow_list_on"), (9, "deny_list_on"), (28, "kyc_on")] {
            let v = enc(G::FeatureEnabled { bit, by: r }.encode_log_data());
            assert_eq!(
                (
                    v["event"].as_str(),
                    v["alert"].as_bool(),
                    v["derived"].as_str()
                ),
                (Some("FeatureEnabled"), Some(true), Some(d))
            );
        }
        let v = enc(G::FeatureDisabled { bit: 28, by: r }.encode_log_data());
        assert_eq!(v["derived"].as_str(), Some("kyc_off"));
        let alert = |d: LogData| enc(d)["alert"].as_bool();
        assert_eq!(
            alert(
                R::DeniedSet {
                    account: a,
                    by: r,
                    on: true
                }
                .encode_log_data()
            ),
            Some(true)
        );
        assert_eq!(
            alert(
                R::AllowedSet {
                    account: a,
                    by: r,
                    on: false
                }
                .encode_log_data()
            ),
            Some(true)
        );
        assert_eq!(
            alert(
                R::DeniedSet {
                    account: a,
                    by: r,
                    on: false
                }
                .encode_log_data()
            ),
            None
        );
        assert_eq!(
            alert(
                R::AllowedSet {
                    account: a,
                    by: r,
                    on: true
                }
                .encode_log_data()
            ),
            None
        );
        let v = enc(R::DeniedSet {
            account: a,
            by: r,
            on: true,
        }
        .encode_log_data());
        assert_eq!(
            (
                v["event"].as_str(),
                v["account"].as_str(),
                v["on"].as_bool()
            ),
            (
                Some("DeniedSet"),
                Some(format!("{a:#x}").as_str()),
                Some(true)
            )
        );
        assert!(
            REGULATED_TOPICS.contains(&R::DeniedSet::SIGNATURE_HASH)
                && REGULATED_TOPICS.contains(&G::FeatureEnabled::SIGNATURE_HASH)
        );
    }

    /// Regulated-kinds spec §7 (M-08): the §3.1 events and `RelaxProposed` are rows of the range with ids as `bytes32` hex; an
    /// `alert` on every `OrderRecorded`, `RelaxProposed`, `AccountFrozen`, `Paused` and on no other; `derived` names what a
    /// `FeatureDisabled(5)`, `FeatureDisabled(10)` and a `RoleRevoked` end. The filter asks for every one of them.
    #[test]
    fn alert_on_relax_proposed() {
        use crate::abi::{IGovernance as G, IRegulatedToken as R};
        let (a, r) = (B256::repeat_byte(0xa1), B256::repeat_byte(0x7e));
        let enc = |d: LogData| {
            pay_events(&[log_of(d)], None)
                .pop()
                .unwrap_or_else(|| panic!("not read"))
        };
        let v = enc(G::RelaxProposed {
            bit: 5,
            account: a,
            action: 3,
            proposer: r,
            eta: 1_800_000_000,
        }
        .encode_log_data());
        assert_eq!(
            (v["event"].as_str(), v["alert"].as_bool()),
            (Some("RelaxProposed"), Some(true)),
            "{v}"
        );
        assert_eq!(
            (v["bit"].as_u64(), v["action"].as_u64(), v["eta"].as_u64()),
            (Some(5), Some(3), Some(1_800_000_000))
        );
        assert_eq!(
            (v["account"].as_str(), v["proposer"].as_str()),
            (
                Some(format!("{a:#x}").as_str()),
                Some(format!("{r:#x}").as_str())
            )
        );
        let alerts = [
            enc(R::OrderRecorded {
                recordId: r,
                orderId: a,
                subject: a,
                beneficiary: r,
                maxAmount: U256::from(5),
                freezeUntil: 9,
                documentHash: r,
            }
            .encode_log_data()),
            enc(R::AccountFrozen {
                account: a,
                r#ref: r,
                recordId: B256::ZERO,
                until: 9,
            }
            .encode_log_data()),
            enc(R::Paused { r#ref: r, until: 9 }.encode_log_data()),
        ];
        for (v, e) in alerts
            .iter()
            .zip(["OrderRecorded", "AccountFrozen", "Paused"])
        {
            assert_eq!(
                (v["event"].as_str(), v["alert"].as_bool()),
                (Some(e), Some(true)),
                "{v}"
            );
        }
        assert_eq!(alerts[1]["until"].as_u64(), Some(9));
        // PFS-0021: an order without a document says so, never a hash of zeros
        let bare = enc(R::OrderRecorded {
            recordId: r,
            orderId: a,
            subject: a,
            beneficiary: r,
            maxAmount: U256::from(5),
            freezeUntil: 9,
            documentHash: B256::ZERO,
        }
        .encode_log_data());
        assert_eq!(bare.get("document_hash"), Some(&json!(null)));
        assert_eq!(alerts[0]["document_hash"], json!(format!("{r:#x}")));
        let quiet = [
            enc(R::AccountUnfrozen {
                account: a,
                r#ref: r,
            }
            .encode_log_data()),
            enc(R::Unpaused { r#ref: r }.encode_log_data()),
            enc(R::OrderRevoked {
                recordId: r,
                reasonRef: a,
            }
            .encode_log_data()),
            enc(R::ForcedTransfer {
                recordId: r,
                from: a,
                to: r,
                amount: U256::from(3),
            }
            .encode_log_data()),
            enc(R::OperatorTransfer {
                from: a,
                to: r,
                amount: U256::from(3),
                r#ref: r,
            }
            .encode_log_data()),
        ];
        for v in &quiet {
            assert!(v["alert"].is_null(), "{v}");
        }
        // `from` / `to` in the client's address form: a native id its address, a derived one `UA_POOL` and `<k>_ua`
        let native = Address::repeat_byte(3).into_word();
        let ft = enc(R::ForcedTransfer {
            recordId: r,
            from: native,
            to: a,
            amount: U256::from(3),
        }
        .encode_log_data());
        assert_eq!(
            (ft["from"].as_str(), ft["to_ua"].as_str()),
            (
                Some(format!("{:#x}", Address::repeat_byte(3)).as_str()),
                Some(format!("{a:#x}").as_str())
            )
        );
        assert_eq!(ft["to"].as_str().map(str::len), Some(42));
        let derived = |d: LogData| enc(d)["derived"].as_str().map(str::to_string);
        assert_eq!(
            derived(G::FeatureDisabled { bit: 5, by: a }.encode_log_data()).as_deref(),
            Some("every_freeze_ended")
        );
        assert_eq!(
            derived(G::FeatureDisabled { bit: 10, by: a }.encode_log_data()).as_deref(),
            Some("every_record_backed_freeze_ended")
        );
        assert_eq!(
            derived(G::FeatureDisabled { bit: 7, by: a }.encode_log_data()),
            None
        );
        assert_eq!(
            derived(
                G::RoleRevoked {
                    bit: 6,
                    account: a,
                    sender: r
                }
                .encode_log_data()
            )
            .as_deref(),
            Some("holder_lost_bit")
        );
        let f = pay_filter(1, 2, vec![Address::repeat_byte(9)], None);
        for t in [
            R::AccountFrozen::SIGNATURE_HASH,
            R::AccountUnfrozen::SIGNATURE_HASH,
            R::ForcedTransfer::SIGNATURE_HASH,
            R::Paused::SIGNATURE_HASH,
            R::Unpaused::SIGNATURE_HASH,
            R::OrderRecorded::SIGNATURE_HASH,
            R::OrderRevoked::SIGNATURE_HASH,
            R::OperatorTransfer::SIGNATURE_HASH,
            G::RelaxProposed::SIGNATURE_HASH,
            G::FeatureDisabled::SIGNATURE_HASH,
            G::RoleRevoked::SIGNATURE_HASH,
        ] {
            assert!(f.topics[0].matches(&t), "{t:#x} not asked");
        }
    }

    fn log_at(address: Address, tx: u8, log_index: u64, data: LogData) -> Log {
        Log {
            inner: alloy::primitives::Log { address, data },
            transaction_hash: Some(B256::repeat_byte(tx)),
            log_index: Some(log_index),
            ..log_of(LogData::new_unchecked(vec![], Default::default()))
        }
    }

    /// Group 3g (spec §7.3): the registry's version events and the token's per-version events reach the client as rows, the
    /// current and the pending feed by name, each event only from its own contract; the filter reads the registry.
    #[test]
    fn indexer_current_feed() {
        let (reg, tok, ua) = (
            Address::repeat_byte(0x5e),
            Address::repeat_byte(0x70),
            B256::repeat_byte(0xd1),
        );
        let ev = |at: Address, i: u64, d: LogData| log_at(at, 3, i, d);
        let logs = vec![
            ev(
                reg,
                0,
                IUARegistry::UAPqzKeyAdded {
                    ua,
                    version: 1,
                    pqzKeyHash: B256::repeat_byte(1),
                    pqzPopHash: B256::repeat_byte(2),
                    pqzKey: vec![7; 4].into(),
                    sig: vec![].into(),
                }
                .encode_log_data(),
            ),
            ev(
                reg,
                1,
                IUARegistry::UAPqzPopStored {
                    ua,
                    version: 1,
                    checkedPqzPop: 2,
                    pqzPop: vec![9].into(),
                }
                .encode_log_data(),
            ),
            ev(
                reg,
                2,
                IUARegistry::UAPqzKeyCurrent { ua, version: 1 }.encode_log_data(),
            ),
            ev(
                tok,
                3,
                IPqzToken::Credited {
                    ua,
                    index: 4,
                    keyVersion: 1,
                    entryRef: B256::repeat_byte(3),
                }
                .encode_log_data(),
            ),
            ev(
                tok,
                4,
                IPqzToken::Debited {
                    ua,
                    keyVersion: 0,
                    rolled: 2,
                    floor: 2,
                    blob: Address::ZERO,
                }
                .encode_log_data(),
            ),
            ev(
                tok,
                5,
                IPqzToken::PqzRolledOver {
                    ua,
                    keyVersion: 0,
                    rolled: 3,
                    accUnits: 1,
                    accHash: B256::ZERO,
                }
                .encode_log_data(),
            ),
            // a registry event from a token, a token event from the registry: dropped
            ev(
                tok,
                6,
                IUARegistry::UAPqzKeyCurrent { ua, version: 9 }.encode_log_data(),
            ),
            ev(
                reg,
                7,
                IPqzToken::Credited {
                    ua,
                    index: 9,
                    keyVersion: 9,
                    entryRef: B256::ZERO,
                }
                .encode_log_data(),
            ),
        ];
        let rows = pqz_key_origin(pay_events(&logs, None), &Line::one(reg));
        let got: Vec<(String, Value, Value)> = rows
            .iter()
            .map(|r| {
                (
                    r["event"].as_str().unwrap().to_string(),
                    r["version"].clone(),
                    r["key_version"].clone(),
                )
            })
            .collect();
        let n = |e: &str, v: Value, k: Value| (e.to_string(), v, k);
        assert_eq!(
            got,
            vec![
                n("UAPqzKeyAdded", json!(1), Value::Null),
                n("UAPqzPopStored", json!(1), Value::Null),
                n("UAPqzKeyCurrent", json!(1), Value::Null),
                n("Credited", Value::Null, json!(1)),
                n("Debited", Value::Null, json!(0)),
                n("PqzRolledOver", Value::Null, json!(0))
            ]
        );
        assert_eq!(
            (rows[0]["feed"].as_str(), rows[2]["feed"].as_str()),
            (Some("pqz_pending"), Some("pqz_current"))
        );
        assert!(rows.iter().all(|r| r["ua"] == json!(format!("{ua:#x}"))));
        assert_eq!(
            rows[3]["entry_ref"],
            json!(format!("{:#x}", B256::repeat_byte(3)))
        );
        let f = pay_filter_with(0, 9, &mut vec![tok], None, &[reg]);
        assert!(
            f.address.iter().any(|a| *a == reg) && f.address.iter().any(|a| *a == tok),
            "the registry is read"
        );
        for t in PQZ_KEY_TOPICS {
            assert!(f.topics[0].iter().any(|x| *x == t), "{t:#x}");
        }
    }

    /// T17 (G): `PaymentMeta` joins its `PaymentSettled` (same token, transaction and payId, the next one), a
    /// `RelayFeePaid` of the router joins the expected token's `PaymentSettled` by `(from, ref)`, amount and payee; no
    /// join by id alone, an unjoined one proves nothing, and neither reaches ExternalPull as a row.
    #[test]
    fn indexer_joins_payment_meta() {
        let (token, fake, router) = (
            Address::repeat_byte(9),
            Address::repeat_byte(0x66),
            Address::repeat_byte(0x7f),
        );
        let (alice, shop, mallory) = (
            Address::repeat_byte(1),
            Address::repeat_byte(2),
            Address::repeat_byte(3),
        );
        let (p, r) = (B256::repeat_byte(4), B256::repeat_byte(5));
        let settled = |from: Address, to: Address, amount: u64, entry_ref: B256| {
            IToken::PaymentSettled {
                from,
                to,
                amount: U256::from(amount),
                feeAmount: U256::ZERO,
                feeRecipient: Address::ZERO,
                entryRef: entry_ref,
            }
            .encode_log_data()
        };
        let no = B256::left_padding_from(&[
            0x01, 0x9a, 0x6e, 0x3c, 0x5f, 0x00, 0x7a, 0x3b, 0x8c, 0x4d, 0x5e, 0x6f, 0x70, 0x81,
            0x92, 0xa3,
        ]);
        let meta = IToken::PaymentMeta {
            payId: p,
            payNo: no,
            save: true,
            schema: 1,
            body: vec![0xab, 0xcd].into(),
        }
        .encode_log_data();
        let fee_by = |token: Address, payer: Address, amount: u64| {
            IRelayFeeRouter::RelayFeePaid {
                r#ref: r,
                target: shop,
                token,
                payer: payer.into_word(),
                payee: Address::repeat_byte(0x1a).into_word(),
                amount: U256::from(amount),
            }
            .encode_log_data()
        };
        let fee = |token: Address, amount: u64| fee_by(token, alice, amount);
        let logs = vec![
            // tx 1: a 0-amount spoof with the same id before the meta, then the meta and its payment
            log_at(token, 1, 0, settled(mallory, shop, 0, p)),
            log_at(token, 1, 1, meta.clone()),
            log_at(token, 1, 2, settled(alice, shop, 100, p)),
            // tx 2: a meta whose payment never settled; a payment of the same id in another tx
            log_at(token, 2, 0, meta.clone()),
            log_at(token, 3, 0, settled(alice, shop, 100, p)),
            // tx 4: an open-mode relay fee (paid to the router, forwarded), and the router's event
            log_at(token, 4, 0, settled(alice, router, 5, r)),
            log_at(router, 4, 1, fee(token, 5)),
            // tx 5: a fake token's relay fee (no payment of a registered token), and one whose amount differs
            log_at(router, 5, 0, fee(fake, 5)),
            log_at(token, 6, 0, settled(alice, router, 4, r)),
            log_at(router, 6, 1, fee(token, 5)),
            // tx 7: a RelayFeePaid from a contract that is not the router
            log_at(token, 7, 0, settled(alice, router, 5, r)),
            log_at(fake, 7, 1, fee(token, 5)),
            // tx 8 / 9: the registered token's payment in the same tx, the router's event naming another token / payer
            log_at(token, 8, 0, settled(alice, router, 5, r)),
            log_at(router, 8, 1, fee_by(fake, alice, 5)),
            log_at(token, 9, 0, settled(alice, router, 5, r)),
            log_at(router, 9, 1, fee_by(token, mallory, 5)),
        ];
        let out = pay_events(&logs, Some(router));
        assert!(out.iter().all(client_ingest_accepts));
        let names: Vec<&str> = out.iter().map(|v| v["event"].as_str().unwrap()).collect();
        assert_eq!(
            names, ["PaymentSettled"; 8],
            "PaymentMeta / RelayFeePaid never reach ExternalPull as rows"
        );
        let with_meta: Vec<(&str, u64)> = out
            .iter()
            .filter(|v| !v["meta_body"].is_null())
            .map(|v| {
                (
                    v["tx_hash"].as_str().unwrap(),
                    v["log_index"].as_u64().unwrap(),
                )
            })
            .collect();
        assert_eq!(
            with_meta,
            [(format!("{:#x}", B256::repeat_byte(1)).as_str(), 2)],
            "only the payment right after its meta"
        );
        assert_eq!(
            (
                out[1]["meta_body"].as_str(),
                out[1]["meta_schema"].as_u64(),
                out[1]["meta_save"].as_bool()
            ),
            (Some("0xabcd"), Some(1), Some(true))
        );
        assert_eq!(
            out[1]["pay_no"], "0x00000000000000000000000000000000019a6e3c5f007a3b8c4d5e6f708192a3",
            "plan T83: the bytes32, 0x-hex"
        );
        assert_eq!(out[1]["from"], format!("{alice:#x}"));
        let relayed: Vec<&str> = out
            .iter()
            .filter(|v| !v["relay_payee"].is_null())
            .map(|v| v["tx_hash"].as_str().unwrap())
            .collect();
        assert_eq!(
            relayed,
            [format!("{:#x}", B256::repeat_byte(4))],
            "the expected token's payment, same (from, ref), amount and payee or router"
        );
        let j = out.iter().find(|v| !v["relay_payee"].is_null()).unwrap();
        assert_eq!(
            (j["relay_target"].as_str(), j["relay_payee"].as_str()),
            (
                Some(format!("{shop:#x}").as_str()),
                Some(format!("{:#x}", Address::repeat_byte(0x1a)).as_str())
            )
        );
        assert!(
            pay_events(&logs, None)
                .iter()
                .all(|v| v["relay_payee"].is_null()),
            "no router: no relay fee joins"
        );
    }

    /// The client's ingest (`dms_blockchain` `chain_event_ingest` `_decode`, bamboo-dms 81cea08): on an EVM chain
    /// `contract`, `from`, `to`, `fee_recipient` and `relayer` must each be `0x` + 40 hex, or the whole range is refused
    /// (review C1). Every row the indexer sends must pass it.
    pub(crate) fn client_ingest_accepts(row: &Value) -> bool {
        let addr = |v: &Value| {
            v.as_str().is_some_and(|s| {
                s.len() == 42
                    && s.starts_with("0x")
                    && s[2..].bytes().all(|b| b.is_ascii_hexdigit())
            })
        };
        ["contract", "from", "to", "fee_recipient", "relayer"]
            .iter()
            .all(|k| row[*k].is_null() || addr(&row[*k]))
    }

    /// pay-meta-tax T42 (`indexer_joins_payment_taxed`, spec §5.4): a `PaymentTaxed` joins the `PaymentSettled` before it of the
    /// same token, transaction, `entryRef`, payer and payee; the row carries `tax`, `tax_mode`, `tax_recipient`, `net` and
    /// `withheld_by`; another payer's or a later payment's `PaymentTaxed` joins nothing; the event is never a row.
    #[test]
    fn indexer_joins_payment_taxed() {
        use crate::abi::{IRegulatedToken, IUALedger};
        let token = Address::repeat_byte(9);
        let (payer, shop, authority) = (
            Address::repeat_byte(0xaa).into_word(),
            Address::repeat_byte(0xbb).into_word(),
            B256::repeat_byte(0x7a),
        );
        let p = B256::repeat_byte(4);
        let settled = |from: B256, amount: u64| {
            IUALedger::UAPaymentSettled {
                from,
                to: shop,
                amount: U256::from(amount),
                feeAmount: U256::ZERO,
                feeRecipient: Address::ZERO,
                entryRef: p,
            }
            .encode_log_data()
        };
        let taxed = |from: B256, tax: u64| {
            IRegulatedToken::PaymentTaxed {
                entryRef: p,
                payee: shop,
                taxRecipient: authority,
                from,
                taxMode: 2,
                tax: U256::from(tax),
                digest: B256::repeat_byte(0xd1),
            }
            .encode_log_data()
        };
        let logs = vec![
            log_at(token, 1, 0, settled(payer, 1_000)),
            log_at(token, 1, 1, taxed(payer, 100)),
            log_at(token, 2, 0, settled(payer, 500)),
            log_at(
                token,
                2,
                1,
                taxed(Address::repeat_byte(0xcc).into_word(), 50),
            ),
            log_at(token, 3, 0, taxed(payer, 7)),
            log_at(token, 3, 1, settled(payer, 70)),
        ];
        let out = pay_events(&logs, None);
        assert!(
            out.iter().all(|v| v["event"] == "PaymentSettled"),
            "PaymentTaxed is never a row: {out:?}"
        );
        assert_eq!(out.len(), 3);
        assert_eq!(
            (
                out[0]["tax"].as_str(),
                out[0]["tax_mode"].as_u64(),
                out[0]["net"].as_str()
            ),
            (Some("100"), Some(2), Some("900"))
        );
        assert_eq!(out[0]["tax_recipient"], format!("{authority:#x}"));
        assert_eq!(out[0]["withheld_by"], out[0]["from"]);
        assert!(
            out[1]["tax"].is_null(),
            "another payer's PaymentTaxed joins nothing"
        );
        assert!(
            out[2]["tax"].is_null(),
            "a PaymentTaxed before its payment joins nothing"
        );
    }

    /// The UA ledger's payment (`UAPaymentSettled`) and execution (`UAMetaTransactionExecuted`) are the same rows as the
    /// address path's; a native id is its address, a derived UA is `UA_POOL` (the holder ERC-20 observers see for every
    /// UA move) with the id in `from_ua` / `to_ua` (fix 1, review C1: the client's ingest takes 20-byte addresses only).
    /// A UA payer's `PaymentMeta` and `RelayFeePaid` join them by `(from, entry_ref)` on the id, like any payment.
    #[test]
    fn ua_payments_are_payment_rows_and_join_their_meta_and_relay_fee() {
        use crate::abi::IUALedger;
        let (token, router, lane) = (
            Address::repeat_byte(9),
            Address::repeat_byte(0x7f),
            Address::repeat_byte(0x1a),
        );
        let (ua, shop, other) = (
            B256::repeat_byte(0xaa),
            B256::repeat_byte(0xbb),
            B256::repeat_byte(0xcc),
        );
        let (p, r) = (B256::repeat_byte(4), B256::repeat_byte(5));
        let pool = format!("{:#x}", crate::metatx::ua_pool());
        assert_eq!(
            crate::metatx::ua_pool(),
            Address::from_word(alloy::primitives::keccak256("scaas.ua.pool.v1")),
            "MetaTxLib.UA_POOL"
        );
        let settled = |from: B256, to: B256, amount: u64, entry_ref: B256| {
            IUALedger::UAPaymentSettled {
                from,
                to,
                amount: U256::from(amount),
                feeAmount: U256::from(1u64),
                feeRecipient: lane,
                entryRef: entry_ref,
            }
            .encode_log_data()
        };
        let meta = IToken::PaymentMeta {
            payId: p,
            payNo: B256::ZERO,
            save: false,
            schema: 1,
            body: vec![0xab].into(),
        }
        .encode_log_data();
        let fee = |payer: B256, payee: B256| {
            IRelayFeeRouter::RelayFeePaid {
                r#ref: r,
                target: token,
                token,
                payer,
                payee,
                amount: U256::from(5u64),
            }
            .encode_log_data()
        };
        let exec = IUALedger::UAMetaTransactionExecuted {
            from: ua,
            relayer: lane,
            batch: U256::from(7u64),
            nonce: U256::ZERO,
            digest: B256::repeat_byte(0xd1),
            feeRecipient: lane,
            fee: U256::from(1u64),
        }
        .encode_log_data();
        let logs = vec![
            log_at(token, 1, 0, meta.clone()),
            log_at(token, 1, 1, settled(ua, shop, 100, p)),
            log_at(token, 1, 2, exec),
            // a UA payer's open-mode relay fee: paid to pad(router), forwarded to the lane
            log_at(token, 2, 0, settled(ua, router.into_word(), 5, r)),
            log_at(router, 2, 1, fee(ua, lane.into_word())),
            // another payer's RelayFeePaid joins nothing, though both rows say UA_POOL
            log_at(token, 3, 0, settled(ua, router.into_word(), 5, r)),
            log_at(router, 3, 1, fee(other, lane.into_word())),
            // a bound derived payee
            log_at(token, 4, 0, settled(ua, shop, 5, r)),
            log_at(router, 4, 1, fee(ua, shop)),
        ];
        assert!(pay_filter(0, 1, vec![token], Some(router)).topics[0]
            .matches(&IUALedger::UAPaymentSettled::SIGNATURE_HASH));
        assert!(pay_filter(0, 1, vec![token], None).topics[0]
            .matches(&IUALedger::UAMetaTransactionExecuted::SIGNATURE_HASH));
        let out = pay_events(&logs, Some(router));
        assert!(
            out.iter().all(client_ingest_accepts),
            "every row passes the client's ingest: {out:?}"
        );
        let names: Vec<&str> = out.iter().map(|v| v["event"].as_str().unwrap()).collect();
        assert_eq!(
            names,
            [
                "PaymentSettled",
                "MetaTransactionExecuted",
                "PaymentSettled",
                "PaymentSettled",
                "PaymentSettled"
            ]
        );
        let id = |b: B256| format!("{b:#x}");
        assert_eq!(
            (out[0]["from"].as_str(), out[0]["to"].as_str()),
            (Some(pool.as_str()), Some(pool.as_str()))
        );
        assert_eq!(
            (out[0]["from_ua"].as_str(), out[0]["to_ua"].as_str()),
            (Some(id(ua).as_str()), Some(id(shop).as_str()))
        );
        assert_eq!(
            (
                out[0]["amount"].as_str(),
                out[0]["fee"].as_str(),
                out[0]["meta_body"].as_str()
            ),
            (Some("100"), Some("1"), Some("0xab"))
        );
        assert_eq!(
            (
                out[1]["from"].as_str(),
                out[1]["from_ua"].as_str(),
                out[1]["digest"].as_str()
            ),
            (
                Some(pool.as_str()),
                Some(id(ua).as_str()),
                Some(id(B256::repeat_byte(0xd1)).as_str())
            )
        );
        assert_eq!(
            out[2]["to"],
            format!("{router:#x}"),
            "a native id is its address"
        );
        assert!(out[2]["to_ua"].is_null(), "and carries no id key");
        assert_eq!(
            out[2]["relay_payee"],
            format!("{lane:#x}"),
            "the UA payer's relay fee joins"
        );
        assert!(
            out[3]["relay_payee"].is_null(),
            "by (from, ref) on the id, never by ref or UA_POOL alone"
        );
        assert_eq!(
            (
                out[4]["relay_payee"].as_str(),
                out[4]["relay_payee_ua"].as_str()
            ),
            (Some(pool.as_str()), Some(id(shop).as_str()))
        );
    }

    /// R18 (ua-mtx-merge): a merged entry emits the `UA…` events only, an EOA's too. With a native id they are the address rows the
    /// client ingests: `from` / `to` the EOA's address, no `from_ua`; the filter reads both topics.
    #[test]
    fn indexer_reads_ua_topics_for_an_eoa() {
        use crate::abi::IUALedger;
        let (token, eoa, shop) = (
            Address::repeat_byte(9),
            Address::repeat_byte(0x11),
            Address::repeat_byte(0x22),
        );
        let exec = IUALedger::UAMetaTransactionExecuted {
            from: eoa.into_word(),
            relayer: Address::repeat_byte(0x1a),
            batch: U256::from(7u64),
            nonce: U256::from(1u64),
            digest: B256::repeat_byte(0xd1),
            feeRecipient: Address::ZERO,
            fee: U256::ZERO,
        }
        .encode_log_data();
        let paid = IUALedger::UAPaymentSettled {
            from: eoa.into_word(),
            to: shop.into_word(),
            amount: U256::from(10u64),
            feeAmount: U256::ZERO,
            feeRecipient: Address::ZERO,
            entryRef: B256::repeat_byte(4),
        }
        .encode_log_data();
        for t in [
            IUALedger::UAMetaTransactionExecuted::SIGNATURE_HASH,
            IUALedger::UAPaymentSettled::SIGNATURE_HASH,
        ] {
            assert!(pay_filter(0, 1, vec![token], None).topics[0].matches(&t));
        }
        let out = pay_events(
            &[log_at(token, 1, 0, paid), log_at(token, 1, 1, exec)],
            None,
        );
        assert!(out.iter().all(client_ingest_accepts), "{out:?}");
        assert_eq!(
            (
                out[0]["event"].as_str(),
                out[0]["from"].as_str(),
                out[0]["to"].as_str()
            ),
            (
                Some("PaymentSettled"),
                Some(format!("{eoa:#x}").as_str()),
                Some(format!("{shop:#x}").as_str())
            )
        );
        assert_eq!(
            (
                out[1]["event"].as_str(),
                out[1]["from"].as_str(),
                out[1]["nonce"].as_str()
            ),
            (
                Some("MetaTransactionExecuted"),
                Some(format!("{eoa:#x}").as_str()),
                Some("1")
            )
        );
        assert!(
            out.iter()
                .all(|v| v["from_ua"].is_null() && v["to_ua"].is_null()),
            "a native id carries no id key"
        );
    }

    /// The payment reference of an EOA's payment (`entry_ref`, the `pay_ref` a client matches) comes from `UAPaymentSettled`: its
    /// `PaymentMeta` joins it by the EOA's address, and its open-mode `RelayFeePaid` (payer the padded EOA) by `(from, ref)`.
    #[test]
    fn pay_ref_reads_ua_payment_settled() {
        use crate::abi::IUALedger;
        let (token, router, lane) = (
            Address::repeat_byte(9),
            Address::repeat_byte(0x7f),
            Address::repeat_byte(0x1a),
        );
        let (eoa, shop) = (Address::repeat_byte(0x11), Address::repeat_byte(0x22));
        let (p, r) = (B256::repeat_byte(4), B256::repeat_byte(5));
        let settled = |to: Address, amount: u64, entry_ref: B256| {
            IUALedger::UAPaymentSettled {
                from: eoa.into_word(),
                to: to.into_word(),
                amount: U256::from(amount),
                feeAmount: U256::ZERO,
                feeRecipient: Address::ZERO,
                entryRef: entry_ref,
            }
            .encode_log_data()
        };
        let logs = vec![
            log_at(
                token,
                1,
                0,
                IToken::PaymentMeta {
                    payId: p,
                    payNo: B256::ZERO,
                    save: false,
                    schema: 1,
                    body: vec![0xab].into(),
                }
                .encode_log_data(),
            ),
            log_at(token, 1, 1, settled(shop, 100, p)),
            log_at(token, 2, 0, settled(router, 5, r)),
            log_at(
                router,
                2,
                1,
                IRelayFeeRouter::RelayFeePaid {
                    r#ref: r,
                    target: shop,
                    token,
                    payer: eoa.into_word(),
                    payee: lane.into_word(),
                    amount: U256::from(5u64),
                }
                .encode_log_data(),
            ),
        ];
        let out = pay_events(&logs, Some(router));
        assert_eq!(out.len(), 2);
        assert_eq!(
            (
                out[0]["entry_ref"].as_str(),
                out[0]["meta_body"].as_str(),
                out[0]["from"].as_str()
            ),
            (
                Some(format!("{p:#x}").as_str()),
                Some("0xab"),
                Some(format!("{eoa:#x}").as_str())
            )
        );
        assert_eq!(
            (out[1]["entry_ref"].as_str(), out[1]["relay_payee"].as_str()),
            (
                Some(format!("{r:#x}").as_str()),
                Some(format!("{lane:#x}").as_str())
            )
        );
    }

    const PQZ: Address = Address::repeat_byte(0x70);
    const ZETHER: Address = Address::repeat_byte(0x71);
    /// A PQZ token created without bit 32.
    const PLAIN: Address = Address::repeat_byte(0x72);
    const A: B256 = B256::repeat_byte(0xa1);
    const SHARED: B256 = B256::repeat_byte(0x5a);
    /// The agreed hash of block 19 and that of block 40, the state's.
    const TO: B256 = B256::repeat_byte(0x19);
    const STATE: B256 = B256::repeat_byte(0x40);

    /// The answer to a header read: [`TO`] for block 19, [`STATE`] for block 40, `null` for another one.
    fn header(r: &Value) -> Value {
        let hash = match r["params"][0].as_str() {
            Some("0x13") => TO,
            Some("0x28") => STATE,
            _ => return json!({"result": null}),
        };
        let mut b =
            serde_json::from_str::<Value>(include_str!("../tests/vectors/hedera_testnet.json"))
                .unwrap()["block"]
                .clone();
        (b["hash"], b["number"]) = (json!(hash), r["params"][0].clone());
        json!({"result": b})
    }

    /// The three tokens of the auditor index's tests; every state read must name [`STATE`] by its hash.
    fn auditor_chain(r: &Value) -> Value {
        use crate::abi::{IAuditorList as L, IPqzEvents as C, IPqzTaxEvents, IZetherTaxEvents};
        use alloy::sol_types::{SolCall, SolValue};
        fn log(token: Address, block: u64, i: u64, d: LogData) -> Value {
            json!({"address": token, "topics": d.topics(), "data": d.data, "blockNumber": format!("{block:#x}"),
                "blockHash": B256::repeat_byte(0xb), "transactionHash": B256::repeat_byte(0xe), "transactionIndex": "0x0",
                "logIndex": format!("{i:#x}"), "removed": false})
        }
        fn paid(r: u8) -> LogData {
            C::ConfidentialTransfer {
                entryRef: B256::repeat_byte(r),
                fromUA: B256::ZERO,
                toUA: B256::ZERO,
                beneficiary: B256::ZERO,
                fee: U256::ZERO,
                sendCounter: 1,
                blob: Address::ZERO,
            }
            .encode_log_data()
        }
        let p = &r["params"][0];
        if r["method"] == "eth_getLogs" {
            let listed = log(
                PQZ,
                11,
                0,
                L::AuditorEnrolled {
                    auditor: A,
                    eta: 40,
                }
                .encode_log_data(),
            );
            // the second read, from block 12: another chain of blocks, one payment
            if p["fromBlock"] == "0xc" {
                return json!({"result": [log(PQZ, 12, 0, paid(2))]});
            }
            let multi = C::ConfidentialTransferMulti {
                entryRef: B256::repeat_byte(2),
                fromUA: B256::ZERO,
                beneficiary: B256::ZERO,
                fee: U256::ZERO,
                sendCounter: 1,
                recipients: vec![],
                mode: 0,
                blob: Address::ZERO,
            };
            let taxed = IPqzTaxEvents::ConfidentialPaymentTaxed {
                entryRef: B256::repeat_byte(1),
                fromUA: B256::ZERO,
                payee: B256::ZERO,
                taxAccount: B256::ZERO,
                feePayee: B256::ZERO,
                beneficiary: B256::ZERO,
                fee: U256::ZERO,
                sendCounter: 1,
                payId: B256::ZERO,
                taxClass: 1,
                blob: Address::ZERO,
                feeBlob: Address::ZERO,
            };
            let ztaxed = IZetherTaxEvents::ConfidentialPaymentTaxed {
                entryRef: B256::repeat_byte(2),
                fromUA: B256::ZERO,
                payee: B256::ZERO,
                taxAccount: B256::ZERO,
                feePayee: B256::ZERO,
                beneficiary: B256::ZERO,
                fee: U256::ZERO,
                sendCounter: 1,
                payId: B256::ZERO,
                taxClass: 1,
            };
            let logs = json!([
                listed,
                log(
                    PQZ,
                    12,
                    0,
                    L::AuditorDisabled { auditor: A }.encode_log_data()
                ),
                log(PQZ, 13, 0, paid(1)),
                log(PQZ, 13, 1, multi.encode_log_data()),
                log(PQZ, 13, 2, paid(3)),
                log(PQZ, 13, 3, taxed.encode_log_data()),
                log(ZETHER, 14, 0, ztaxed.encode_log_data()),
                log(ZETHER, 14, 1, paid(3)),
                log(PLAIN, 15, 0, paid(3)),
            ]);
            let n = |v: &Value| {
                u64::from_str_radix(v.as_str().unwrap().trim_start_matches("0x"), 16).unwrap()
            };
            let asked = n(&p["fromBlock"])..=n(&p["toBlock"]);
            let logs = logs.as_array().unwrap().iter();
            let logs = logs.filter(|l| asked.contains(&n(&l["blockNumber"])));
            return json!({"result": logs.collect::<Vec<_>>()});
        }
        if r["method"] == "eth_getBlockByNumber" {
            return header(r);
        }
        // the token's `features()` are not asked (the call reverts below): the admin can clear bit 32
        if r["method"] == "eth_getStorageAt" {
            assert_eq!(r["params"][2]["blockHash"], json!(STATE), "pinned too");
            // slot 0 of the family's namespace: `auditorList`, beside other words' bytes
            let (token, slot) = (&r["params"][0], &r["params"][1]);
            let pqz = "0xda865ec17214f25b93cdb133d719c79392c290a4b9089fd0bba156256c521500";
            let zether = "0xd1eef6cbeb7b383e0a92b3cb723053d5c39c76707d89da6b14ff91b83198ce00";
            let (byte, off) = match (*token == json!(ZETHER), slot.as_str()) {
                (false, Some(s)) if s == pqz => (30, 26),
                (true, Some(s)) if s == zether => (26, 30),
                _ => return json!({"result": B256::ZERO}),
            };
            let mut w = [0u8; 32];
            w[31 - off] = 1;
            w[31 - byte] = u8::from(*token != json!(PLAIN));
            return json!({"result": B256::from(w)});
        }
        assert_eq!(
            r["params"][1],
            json!({"blockHash": STATE, "requireCanonical": true}),
            "a state read is pinned"
        );
        let to: Address = p["to"].as_str().unwrap().parse().unwrap();
        let input = p["input"].as_str().or(p["data"].as_str()).unwrap();
        let input = alloy::hex::decode(input).unwrap();
        let entry = input.get(4).copied().unwrap_or_default();
        let out = match <[u8; 4]>::try_from(&input[..4]).unwrap() {
            // entry 1: the list's auditor `A`; 2: the shared one; 3: both words empty
            L::entryAuditorUACall::SELECTOR => {
                (if entry == 1 { A } else { B256::ZERO }).abi_encode()
            }
            L::entryAuditorMetaCall::SELECTOR => match entry {
                1 => (false, U256::from(2), U256::ZERO).abi_encode(),
                2 => (true, U256::from(1), U256::from(4)).abi_encode(),
                _ => (false, U256::ZERO, U256::ZERO).abi_encode(),
            },
            // SAU-0038: no second auditor on any of them
            crate::abi::ISecondAuditor::secondAuditorOfCall::SELECTOR => vec![0; 8 * 32],
            L::auditorUAOfCall::SELECTOR if to != ZETHER => SHARED.abi_encode(),
            L::auditorKeyOfCall::SELECTOR if to == ZETHER => {
                alloy::primitives::Bytes::from(vec![7u8; 48]).abi_encode()
            }
            _ => {
                return json!({"error": {"code": 3, "message": "execution reverted", "data": "0x"}})
            }
        };
        json!({"result": format!("0x{}", alloy::hex::encode(out))})
    }

    fn auditor_chain_of(urls: Vec<String>) -> Chain {
        let cfg = crate::config::ChainCfg {
            evm_chain_number: 296,
            rpc_urls: urls,
            ..Default::default()
        };
        Chain::with_signer(&cfg, alloy::signers::local::PrivateKeySigner::random()).unwrap()
    }

    /// ABS-0008, ABS-0012: the index takes the list and the assignments from their events and an entry's auditor and flag from the
    /// entry's record in state: a list entry's UA; a shared one's of its epoch (PQZ `auditorUAOf`, Zether the UA of
    /// `auditorKeyOf`); two empty words are no auditor on a token created with bit 32, cleared since or not (review M-5), and "not
    /// recorded" on one created without. A range read
    /// again after a reorganisation takes the first read's rows back.
    #[tokio::test]
    async fn auditor_index_reads_the_entries_records() {
        let zether_shared =
            keccak256([&keccak256("scaas.ua.zether-bls12381.v1")[..], &[7u8; 48]].concat());
        let (url, _) = crate::chain::tests::fake_rpc(auditor_chain).await;
        let chain = auditor_chain_of(vec![url]);
        let (_t, st) = crate::store::tests::scratch().await;
        let tokens = [PQZ, ZETHER, PLAIN];
        let of = |token: Address, ua: B256| {
            let st = &st;
            async move {
                let r = st
                    .auditor_entries("evm:296", &token[..], &ua[..], (-1, -1), 9)
                    .await
                    .unwrap();
                r.iter()
                    .map(|e| {
                        (
                            e.block,
                            e.log_index,
                            e.shared,
                            e.auditor_check,
                            e.epoch,
                            e.recorded,
                        )
                    })
                    .collect::<Vec<_>>()
            }
        };
        index_auditors(&chain, (&st, "evm:296"), &tokens, (10, 19), (19, TO), STATE)
            .await
            .unwrap();
        let listed = || async {
            st.auditor_subjects("evm:296", &PQZ[..], None, &[], 9)
                .await
                .unwrap()
        };
        assert!(listed().await.is_empty(), "disabled at 12");
        assert_eq!(
            of(PQZ, A).await,
            [(13, 0, false, 2, 0, true), (13, 3, false, 2, 0, true)]
        );
        assert_eq!(
            of(PQZ, SHARED).await,
            [(13, 1, true, 1, 4, true)],
            "entry 3 has no auditor"
        );
        assert_eq!(of(ZETHER, zether_shared).await, [(14, 0, true, 1, 4, true)]);
        assert_eq!(
            of(PLAIN, SHARED).await,
            [(15, 0, false, 0, 0, false)],
            "not recorded, said so"
        );
        assert_eq!(
            st.auditor_line("evm:296", &PLAIN[..]).await.unwrap(),
            Some((10, 19))
        );
        index_auditors(&chain, (&st, "evm:296"), &tokens, (12, 19), (19, TO), STATE)
            .await
            .unwrap();
        assert_eq!(
            listed().await,
            [(A.to_vec(), 40)],
            "the disable was reorganised away"
        );
        assert!(of(PQZ, A).await.is_empty());
        assert_eq!(of(PQZ, SHARED).await, [(12, 0, true, 1, 4, true)]);
    }

    /// SAU-0038, SAU-0072 (row 15, the index as a reader): the two second-auditor words are read first. An entry with C has a row of the
    /// token's auditor only with that auditor's copy; an entry whose words the token does not give has none, its other views
    /// answering or not. `SecondAuditorNamed` gives C's own row from the record in state, of either family and a pool payout's too,
    /// none when the record names another; a range read again takes its rows back.
    #[tokio::test]
    async fn auditor_index_reads_the_second_auditor_first() {
        use crate::abi::{IAuditorList as L, ISecondAuditor as S};
        use alloy::sol_types::SolCall;
        const C: B256 = B256::repeat_byte(0xc0);
        fn chain_with_c(r: &Value) -> Value {
            let mut built = auditor_chain(r);
            if r["method"] == "eth_getLogs" {
                let logs = built["result"].as_array_mut().unwrap();
                if r["params"][0]["fromBlock"] == "0xc" {
                    return built;
                }
                for (token, entry, i, pool) in [
                    (PQZ, 1, 0, false),
                    (PQZ, 2, 1, false),
                    (ZETHER, 5, 2, true),
                    (PQZ, 6, 3, false),
                ] {
                    let d = S::SecondAuditorNamed {
                        secondAuditorUA: C,
                        r#ref: B256::repeat_byte(entry),
                        index: i,
                        pool,
                    }
                    .encode_log_data();
                    let mut l = logs[0].clone();
                    (l["address"], l["topics"], l["data"]) =
                        (json!(token), json!(d.topics()), json!(d.data));
                    (l["blockNumber"], l["logIndex"]) = (json!("0x10"), json!(format!("{i:#x}")));
                    logs.push(l);
                }
                return built;
            }
            let p = &r["params"][0];
            let input = p["input"].as_str().or(p["data"].as_str()).unwrap_or("0x");
            let input = alloy::hex::decode(input).unwrap_or_default();
            let list = [
                L::entryAuditorUACall::SELECTOR,
                L::entryAuditorMetaCall::SELECTOR,
            ];
            if r["method"] == "eth_call" && list.iter().any(|x| input[..4] == *x) {
                assert!(
                    ![2, 3, 5, 6].contains(&input[4]),
                    "read before its two words"
                );
            }
            if r["method"] != "eth_call" || input[..4] != S::secondAuditorOfCall::SELECTOR {
                return built;
            }
            // entry 1: with the copy of the token's auditor; 2 and 5: without; 6: another C's; 3: not answered
            let (ua, copy, form) = match input[4] {
                1 => (C, 1, 1),
                2 | 5 => (C, 0, 2),
                6 => (B256::repeat_byte(0xc1), 0, 1),
                _ => {
                    return json!({"error": {"code": 3, "message": "execution reverted", "data": "0x"}})
                }
            };
            // the record's words: eight on a Zether token, twelve on a PQZ token
            let n = if p["to"] == json!(ZETHER) { 8 } else { 12 };
            let mut w = vec![B256::ZERO; n];
            w[0] = ua;
            for (i, v) in [(1, 7), (2, copy), (3, u8::from(n == 8)), (4, 3), (5, form)] {
                w[i] = B256::with_last_byte(v);
            }
            json!({"result": format!("0x{}", alloy::hex::encode(w.concat()))})
        }
        let (url, _) = crate::chain::tests::fake_rpc(chain_with_c).await;
        let chain = auditor_chain_of(vec![url]);
        let (_t, st) = crate::store::tests::scratch().await;
        let tokens = [PQZ, ZETHER, PLAIN];
        let read = |from: u64| {
            let (chain, st) = (&chain, &st);
            async move {
                index_auditors(chain, (st, "evm:296"), &tokens, (from, 19), (19, TO), STATE)
                    .await
                    .unwrap()
            }
        };
        let second = |token: Address| {
            let st = &st;
            async move {
                let r = st.second_auditor_entries("evm:296", &token[..], &C[..], (-1, -1), 9);
                let r = r.await.unwrap();
                r.iter()
                    .map(|e| {
                        assert_eq!((e.idx, e.legs, &e.second_auditor[..]), (7, 3, &C[..]));
                        let at = (e.block, e.log_index, e.entry_ref[0]);
                        (at, e.state_copy, e.pool, e.form)
                    })
                    .collect::<Vec<_>>()
            }
        };
        read(10).await;
        let of = |token: Address, ua: B256| {
            let st = &st;
            async move {
                let r = st.auditor_entries("evm:296", &token[..], &ua[..], (-1, -1), 9);
                r.await.unwrap().len()
            }
        };
        assert_eq!(of(PQZ, A).await, 2, "entry 1 carries the copy");
        assert_eq!(of(PQZ, SHARED).await, 0, "entry 2 does not");
        assert_eq!(of(PLAIN, SHARED).await, 0, "the words are not supplied");
        assert_eq!(
            second(PQZ).await,
            [((16, 0, 1), true, false, 1), ((16, 1, 2), false, false, 2)]
        );
        assert_eq!(second(ZETHER).await, [((16, 2, 5), false, true, 2)]);
        read(12).await;
        assert!(second(PQZ).await.is_empty() && second(ZETHER).await.is_empty());
    }

    /// Review C-1: a token's own odd answer is no row and stops no other token: a place above 2^63, a view that reverts, one that runs out
    /// of gas, one whose answer is no word. Only an endpoint that fails stops the range, which is read again.
    #[tokio::test]
    async fn auditor_index_outlives_a_bad_token() {
        use crate::abi::{IAuditorList as L, ISecondAuditor as S};
        use alloy::sol_types::{SolCall, SolValue};
        use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
        const BAD: Address = Address::repeat_byte(0xbd);
        static BUSY: AtomicBool = AtomicBool::new(false);
        fn with_a_bad_token(r: &Value) -> Value {
            let p = &r["params"][0];
            if r["method"] == "eth_getLogs" {
                let mut built = auditor_chain(r);
                let logs = built["result"].as_array_mut().unwrap();
                let paid = logs[2].clone();
                for entry in 1..=7u8 {
                    let (mut l, r) = (paid.clone(), B256::repeat_byte(entry));
                    l["address"] = json!(BAD);
                    l["logIndex"] = json!(format!("{entry:#x}"));
                    if entry == 1 {
                        let d = S::SecondAuditorNamed {
                            secondAuditorUA: A,
                            r#ref: r,
                            index: 0,
                            pool: false,
                        };
                        let d = d.encode_log_data();
                        (l["topics"], l["data"]) = (json!(d.topics()), json!(d.data));
                    } else {
                        l["topics"][1] = json!(r);
                    }
                    logs.insert(0, l);
                }
                return built;
            }
            if r["method"] != "eth_call" || p["to"] != json!(BAD) {
                return auditor_chain(r);
            }
            let input = p["input"].as_str().or(p["data"].as_str()).unwrap();
            let input = alloy::hex::decode(input).unwrap();
            let (view, entry) = (<[u8; 4]>::try_from(&input[..4]).unwrap(), input[4]);
            let error = |m: &str| json!({"error": {"code": -32000, "message": m}});
            let out = match (view, entry) {
                (S::secondAuditorOfCall::SELECTOR, 1) => {
                    let mut w = [B256::ZERO; 8];
                    (w[0], w[1]) = (A, U256::from(u64::MAX).into());
                    w.concat()
                }
                (S::secondAuditorOfCall::SELECTOR, 2) if BUSY.load(SeqCst) => return error("busy"),
                // it burns what it is given: without a bound the endpoint's own time limit ends the call
                (S::secondAuditorOfCall::SELECTOR, 2) => {
                    return error(match p["gas"] == "0x989680" {
                        true => "out of gas",
                        false => "request timed out",
                    })
                }
                (S::secondAuditorOfCall::SELECTOR, _) => vec![0; 8 * 32],
                (L::entryAuditorUACall::SELECTOR, 3) => return error("execution reverted"),
                (L::entryAuditorUACall::SELECTOR, 4) => return error("EVM error: InvalidFEOpcode"),
                (L::entryAuditorUACall::SELECTOR, _) => B256::ZERO.abi_encode(),
                (L::entryAuditorMetaCall::SELECTOR, 5) => vec![1],
                (L::entryAuditorMetaCall::SELECTOR, 7) => {
                    return error("gas required exceeds allowance (1)")
                }
                (L::entryAuditorMetaCall::SELECTOR, _) => {
                    (true, U256::from(1), U256::from(4)).abi_encode()
                }
                // entry 6: a shared auditor recorded, and neither view gives it
                _ => return error("out of gas"),
            };
            json!({"result": alloy::hex::encode_prefixed(out)})
        }
        let (url, _) = crate::chain::tests::fake_rpc(with_a_bad_token).await;
        let chain = auditor_chain_of(vec![url]);
        let (_t, st) = crate::store::tests::scratch().await;
        let read = || {
            let all = [BAD, PQZ];
            let (chain, st) = (&chain, &st);
            async move {
                let r = index_auditors(chain, (st, "evm:296"), &all, (10, 19), (19, TO), STATE);
                let r = r.await;
                let good = st.auditor_entries("evm:296", &PQZ[..], &A[..], (-1, -1), 9);
                let bad = st.second_auditor_entries("evm:296", &BAD[..], &A[..], (-1, -1), 9);
                let line = st.auditor_line("evm:296", &PQZ[..]).await.unwrap();
                let (good, bad) = (good.await.unwrap().len(), bad.await.unwrap().len());
                (r.map_err(|e| format!("{e:#}")), good, bad, line)
            }
        };
        // the control: an endpoint that does not answer
        BUSY.store(true, SeqCst);
        let (r, good, _, line) = read().await;
        assert!(r.unwrap_err().contains("busy"));
        assert_eq!((good, line), (0, None), "nothing written, read again");
        BUSY.store(false, SeqCst);
        assert_eq!(read().await, (Ok(()), 2, 0, Some((10, 19))));
    }

    /// Review M-8: a read of the auditor index that fails stops no payment: the range is ingested and the client's cursor moves. The
    /// index keeps its place and reads on from there in the next round, a range set back included.
    #[tokio::test]
    async fn auditor_index_failure_does_not_stop_the_feed() {
        use crate::adapter::tests::{fake_external_pull, Fake};
        use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
        static BUSY: AtomicBool = AtomicBool::new(true);
        let (url, _) = crate::chain::tests::fake_rpc(|r| match r["method"].as_str() {
            Some("eth_blockNumber") => json!({"result": "0x28"}),
            Some("eth_call") if BUSY.load(SeqCst) => {
                json!({"error": {"code": -32000, "message": "busy"}})
            }
            _ => auditor_chain(r),
        })
        .await;
        let chain = auditor_chain_of(vec![url]);
        let (external_pull, o) = fake_external_pull(Fake {
            tokens: json!([{"address": format!("{PQZ:#x}"), "decimals": 6}]),
            ..Default::default()
        })
        .await;
        let (_t, st) = crate::store::tests::scratch().await;
        let line = || async { st.auditor_line("evm:296", &PQZ[..]).await.unwrap() };
        let r = step_health(
            &chain,
            &external_pull,
            None,
            &Line::default(),
            &mut PqzHealth::default(),
            &mut PqzOwners::default(),
            Some((&st, "evm:296")),
        )
        .await;
        r.unwrap();
        assert_eq!(o.lock().unwrap().ingests, 1, "the payments went on");
        assert_eq!(line().await, Some((1, 0)), "nothing read, from block 1 on");
        // the feed's next range starts at 30: the index still starts at 1
        let follow = |from: u64| {
            let (chain, st) = (&chain, &st);
            async move {
                follow_auditors(chain, (st, "evm:296"), &[PQZ], from, (40, STATE), STATE).await
            }
        };
        follow(30).await.unwrap_err();
        assert_eq!(line().await, Some((1, 0)));
        BUSY.store(false, SeqCst);
        follow(30).await.unwrap();
        assert_eq!(line().await, Some((1, 40)));
        let entries = || async {
            st.auditor_entries("evm:296", &PQZ[..], &A[..], (-1, -1), 9)
                .await
                .unwrap()
                .len()
        };
        assert_eq!(entries().await, 2);
        // the cursor set back to 13, the read fails: nothing from 13 on is answered until it was read again
        BUSY.store(true, SeqCst);
        follow(13).await.unwrap_err();
        assert_eq!((line().await, entries().await), (Some((1, 12)), 0));
        BUSY.store(false, SeqCst);
        follow(41).await.unwrap();
        assert_eq!((line().await, entries().await), (Some((1, 40)), 2));
    }

    /// ABS-0008: `auditorList` is where the contracts' layout pin has it, for each family, and no other byte is read.
    #[test]
    fn auditor_list_is_the_pinned_byte() {
        let pin = include_str!("../../smartcontracts/evm/test/v2/layout/namespaces.json");
        let pin: Value = serde_json::from_str(pin).unwrap();
        for (family, (slot, byte)) in ["pqz", "zether"].into_iter().zip(AUDITOR_LIST) {
            let p = &pin[family];
            let labels = p["labels"].as_array().unwrap();
            let i = labels.iter().position(|l| l == "auditorList").unwrap();
            let at = |k: &str| p[k][i].as_u64().unwrap();
            assert_eq!(p["root"], json!(slot), "{family}");
            assert_eq!((at("slots"), at("inner"), at("widths")), (0, 0, 1));
            assert_eq!(at("bytes"), byte as u64, "{family}");
        }
    }

    /// ARCH-POS-0015, review M-3: a range's logs and records are one read, of the first endpoint at one block's hash. A read of
    /// it that fails, or a last block that is no longer the agreed one, writes nothing: no other endpoint fills in a word, and the
    /// range is read again. The control: the same read whole.
    #[tokio::test]
    async fn auditor_index_reads_one_source_at_one_block() {
        use alloy::sol_types::SolCall;
        type Answer = fn(&Value) -> Value;
        let half: Answer = |r| {
            let meta = crate::abi::IAuditorList::entryAuditorMetaCall::SELECTOR;
            match r["params"][0]["input"].as_str() {
                Some(i) if i.starts_with(&alloy::hex::encode_prefixed(meta)) => {
                    json!({"error": {"code": -32000, "message": "busy"}})
                }
                _ => auditor_chain(r),
            }
        };
        let moved: Answer = |r| {
            let mut a = auditor_chain(r);
            if r["method"] == "eth_getBlockByNumber" {
                a["result"]["hash"] = json!(B256::repeat_byte(0x20));
            }
            a
        };
        for (first, whole) in [
            (half, false),
            (moved, false),
            (auditor_chain as Answer, true),
        ] {
            let (a, _) = crate::chain::tests::fake_rpc(first).await;
            let (b, asked) = crate::chain::tests::fake_rpc(auditor_chain).await;
            let chain = auditor_chain_of(vec![a, b]);
            let (_t, st) = crate::store::tests::scratch().await;
            let r =
                index_auditors(&chain, (&st, "evm:296"), &[PQZ], (10, 19), (19, TO), STATE).await;
            assert_eq!(r.is_ok(), whole, "{r:?}");
            let line = st.auditor_line("evm:296", &PQZ[..]).await.unwrap();
            assert_eq!(line, whole.then_some((10, 19)));
            assert_eq!(asked.load(std::sync::atomic::Ordering::SeqCst), 0);
        }
    }

    /// Merge TODO a (recipe M1 on the EVM indexer): no registered token ⇒ nobody can filter this range, so the
    /// cursor stays put (a token activated later still gets its events) and no RPC is spent.
    #[tokio::test]
    async fn no_tokens_holds_the_cursor() {
        use crate::adapter::tests::{fake_external_pull, Fake};
        let (external_pull, o) = fake_external_pull(Fake {
            tokens: json!([]),
            ..Default::default()
        })
        .await;
        let cfg = crate::config::ChainCfg {
            evm_chain_number: 7,
            rpc_urls: vec!["http://127.0.0.1:9".into()],
            ..Default::default()
        };
        let chain =
            Chain::with_signer(&cfg, alloy::signers::local::PrivateKeySigner::random()).unwrap();
        assert!(!step(&chain, &external_pull, None).await.unwrap());
        assert_eq!(o.lock().unwrap().ingests, 0, "cursor not advanced");
    }

    /// Fable recheck 3 R3-1: the head the indexer reads from the first endpoint feeds the chain's shared head (what a failover
    /// endpoint is checked against), for every `Chain` of the table. Control: a fresh `Chain` has seen nothing.
    #[tokio::test]
    async fn the_indexer_head_feeds_the_shared_head() {
        use crate::adapter::tests::{fake_external_pull, Fake};
        let (external_pull, _) = fake_external_pull(Fake {
            tokens: json!([{"address": format!("{:#x}", Address::repeat_byte(1)), "decimals": 6}]),
            ..Default::default()
        })
        .await;
        let (url, _) = crate::chain::tests::fake_rpc(|r| match r["method"].as_str() {
            Some("eth_blockNumber") => json!({"result": "0x64"}),
            _ => json!({"error": {"code": -32000, "message": "busy"}}),
        })
        .await;
        let cfg = crate::config::ChainCfg {
            evm_chain_number: 296,
            rpc_urls: vec![url],
            ..Default::default()
        };
        let (chain, lane) = (
            Chain::with_signer(&cfg, alloy::signers::local::PrivateKeySigner::random()).unwrap(),
            Chain::with_signer(&cfg, alloy::signers::local::PrivateKeySigner::random()).unwrap(),
        );
        assert_eq!(lane.seen_head(), 0, "control");
        let _ = step(&chain, &external_pull, None).await;
        assert_eq!((chain.seen_head(), lane.seen_head()), (0x64, 0x64));
    }

    /// Group 3h (pqz-proof-path spec §10, C11): `ProofStoreSet(previous, next)` is a row and an alert (as 3e's tax recipient: a
    /// holder of bit 24 changed what each later debit leaves in history); a `PqzDebitProof` is no row (no proof data indexed, no
    /// archive); the filter asks for the one, not the other.
    #[test]
    fn indexer_proof_store_set_alert() {
        use crate::abi::IPqzToken as P;
        let tok = Address::repeat_byte(0x70);
        let logs = vec![
            log_at(
                tok,
                1,
                0,
                P::ProofStoreSet {
                    previous: 0,
                    next: 1,
                }
                .encode_log_data(),
            ),
            log_at(
                tok,
                2,
                0,
                P::PqzDebitProof {
                    blob: Address::repeat_byte(0xb0),
                    ua: B256::repeat_byte(0xd1),
                    sendCounter: 3,
                    header: vec![0x11; 640].into(),
                    proof: vec![0x22; 9].into(),
                }
                .encode_log_data(),
            ),
        ];
        let rows = pay_events(&logs, None);
        assert!(rows.iter().all(client_ingest_accepts));
        assert_eq!(rows.len(), 1, "{rows:?}");
        assert_eq!(
            (
                rows[0]["event"].as_str(),
                rows[0]["previous"].as_u64(),
                rows[0]["next"].as_u64(),
                rows[0]["alert"].as_bool()
            ),
            (Some("ProofStoreSet"), Some(0), Some(1), Some(true)),
            "{}",
            rows[0]
        );
        assert!(PQZ_VERIFIER_TOPICS.contains(&P::ProofStoreSet::SIGNATURE_HASH));
        assert!(
            !PQZ_VERIFIER_TOPICS.contains(&P::PqzDebitProof::SIGNATURE_HASH),
            "no PqzDebitProof data indexed"
        );
    }

    /// Round 3t (spec §10): `VerifierFeeProposed` a row with `alert` (the hostage notice, T29), `VerifierFeeSet` a row without
    /// (`previous == next`: a cancel); both topics followed.
    #[test]
    fn verifier_fee_rows() {
        use crate::abi::IPqzToken as P;
        let t = Address::repeat_byte(0x7a);
        let logs = vec![
            log_at(
                t,
                1,
                0,
                P::VerifierFeeProposed {
                    current: 2,
                    next: 5,
                    eta: 1_800_000_000,
                }
                .encode_log_data(),
            ),
            log_at(
                t,
                2,
                0,
                P::VerifierFeeSet {
                    previous: 2,
                    next: 2,
                }
                .encode_log_data(),
            ),
        ];
        let rows = pay_events(&logs, None);
        assert!(rows.iter().all(client_ingest_accepts));
        assert_eq!(rows.len(), 2, "{rows:?}");
        assert_eq!(
            (
                rows[0]["event"].as_str(),
                rows[0]["next"].as_u64(),
                rows[0]["eta"].as_u64(),
                rows[0]["alert"].as_bool()
            ),
            (
                Some("VerifierFeeProposed"),
                Some(5),
                Some(1_800_000_000),
                Some(true)
            ),
            "{}",
            rows[0]
        );
        assert_eq!(
            (
                rows[1]["event"].as_str(),
                rows[1]["previous"].as_u64(),
                rows[1]["next"].as_u64(),
                rows[1]["alert"].as_bool()
            ),
            (Some("VerifierFeeSet"), Some(2), Some(2), None),
            "{}",
            rows[1]
        );
        assert!(PQZ_VERIFIER_TOPICS.contains(&P::VerifierFeeProposed::SIGNATURE_HASH));
        assert!(PQZ_VERIFIER_TOPICS.contains(&P::VerifierFeeSet::SIGNATURE_HASH));
        // the health stamp `pqz_verifier_fee`: unknown before the first `VerifierFeeSet`, its `next` after, kept across ranges
        let (mut rows, mut state) = (rows, PqzHealth::default());
        pqz_health(&mut state, &mut rows);
        assert_eq!(
            (
                rows[0]["pqz_verifier_fee"].is_null(),
                rows[1]["pqz_verifier_fee"].as_u64()
            ),
            (true, Some(2)),
            "{rows:?}"
        );
        let mut later = pay_events(
            &[
                log_at(
                    t,
                    3,
                    0,
                    P::VerifierFeeSet {
                        previous: 2,
                        next: 0,
                    }
                    .encode_log_data(),
                ),
                log_at(
                    t,
                    4,
                    0,
                    P::VerifierFeeProposed {
                        current: 0,
                        next: 4,
                        eta: 1,
                    }
                    .encode_log_data(),
                ),
            ],
            None,
        );
        pqz_health(&mut state, &mut later);
        assert_eq!(
            (
                later[0]["pqz_verifier_fee"].as_u64(),
                later[1]["pqz_verifier_fee"].as_u64()
            ),
            (Some(0), Some(0)),
            "{later:?}"
        );
    }

    /// Fable E N-9: a fresh state (a restart) knows nothing: a token's first verifier rows before anything that sets them are stamped
    /// `pqz_verifier_revoked: null` and epoch `null`, never "not revoked"; a revocation, a new verifier and a verified op set them.
    #[test]
    fn pqz_health_is_unknown_until_seen() {
        use crate::abi::{IPqzEvents as C, IPqzToken as P};
        let tok = Address::repeat_byte(0x70);
        let (ver, next) = (B256::repeat_byte(0x0e), B256::repeat_byte(0x0f));
        let mut rows = pay_events(
            &[
                log_at(
                    tok,
                    1,
                    0,
                    P::PqzVerifierProposed {
                        current: ver,
                        next,
                        eta: 1,
                    }
                    .encode_log_data(),
                ),
                log_at(
                    tok,
                    2,
                    0,
                    P::PqzVerifierCancelled { next }.encode_log_data(),
                ),
                log_at(
                    tok,
                    3,
                    0,
                    C::PqzVerifierRevoked {
                        previous: ver,
                        pqzVerifierEpoch: 3,
                    }
                    .encode_log_data(),
                ),
                log_at(
                    tok,
                    4,
                    0,
                    P::PqzVerifierSet {
                        previous: B256::ZERO,
                        next,
                        pqzVerifierEpoch: 4,
                    }
                    .encode_log_data(),
                ),
            ],
            None,
        );
        pqz_health(&mut PqzHealth::default(), &mut rows);
        let st = |r: &Value| {
            (
                r["pqz_verifier_revoked"].as_bool(),
                r["pqz_verifier_epoch"].as_u64(),
            )
        };
        assert_eq!(
            rows.iter().map(st).collect::<Vec<_>>(),
            [
                (None, None),
                (None, None),
                (Some(true), Some(3)),
                (Some(false), Some(4))
            ]
        );
        assert!(
            rows[0]["pqz_verifier_revoked"].is_null(),
            "unknown is null, not absent"
        );
        assert!(rows.iter().all(client_ingest_accepts));
    }

    /// Group 3f (spec §11.1, Codex #10): a `PqzVerified` joins the op event after it of the same token and transaction
    /// (`ConfidentialTransfer`, `ConfidentialTransferMulti`, `Unshielded`) as `pqz_verified`, with the transaction's position
    /// in its block (`tx_index`) for the audit replay, and is never a row of its own; one of another token joins nothing; the
    /// verifier's events are rows, `PqzVerifierProposed` (with `eta`) and `PqzVerifierRevoked` alerts; per token the state
    /// (`pqz_last_verdict_at`: the block of the last `PqzVerified`, the epoch, revoked) is kept across ranges and stamped on its
    /// rows; the filter asks for every one of them.
    #[test]
    fn indexer_joins_proof_offchain_with_position() {
        use crate::abi::{IPqzEvents as C, IPqzToken as P};
        let (tok, other) = (Address::repeat_byte(0x70), Address::repeat_byte(0x71));
        let (sh, ph, ver, ua, next) = (
            B256::repeat_byte(1),
            B256::repeat_byte(2),
            B256::repeat_byte(0x0e),
            B256::repeat_byte(0xd1),
            B256::repeat_byte(0x0f),
        );
        let blob = Address::repeat_byte(0xb0);
        let verified = || {
            P::PqzVerified {
                statementHash: sh,
                proofHash: ph,
                verifier: ver,
                pqzVerifierEpoch: 2,
            }
            .encode_log_data()
        };
        let at = |a: Address, tx: u8, i: u64, pos: u64, block: u64, d: LogData| {
            let mut l = log_at(a, tx, i, d);
            (l.transaction_index, l.block_number) = (Some(pos), Some(block));
            l
        };
        let unshielded = || {
            C::Unshielded {
                ua,
                amount: U256::from(9),
                recipient: B256::repeat_byte(0x99),
                blob,
            }
            .encode_log_data()
        };
        let logs = vec![
            at(tok, 1, 0, 4, 10, verified()),
            at(
                tok,
                1,
                1,
                4,
                10,
                C::ConfidentialTransfer {
                    entryRef: B256::repeat_byte(3),
                    fromUA: ua,
                    toUA: B256::repeat_byte(0xd2),
                    beneficiary: B256::ZERO,
                    fee: U256::from(3),
                    sendCounter: 5,
                    blob,
                }
                .encode_log_data(),
            ),
            at(tok, 2, 0, 0, 11, verified()),
            at(
                tok,
                2,
                1,
                0,
                11,
                C::ConfidentialTransferMulti {
                    entryRef: B256::repeat_byte(4),
                    fromUA: ua,
                    beneficiary: B256::ZERO,
                    fee: U256::from(3),
                    sendCounter: 6,
                    recipients: vec![B256::repeat_byte(0xd2), B256::repeat_byte(0xd3)],
                    mode: 1,
                    blob,
                }
                .encode_log_data(),
            ),
            at(tok, 3, 0, 2, 12, verified()),
            at(tok, 3, 1, 2, 12, unshielded()),
            // another token's verdict beside this token's op: no join
            at(other, 4, 0, 1, 12, verified()),
            at(tok, 4, 1, 1, 12, unshielded()),
            at(
                tok,
                5,
                0,
                0,
                13,
                P::PqzVerifierProposed {
                    current: ver,
                    next,
                    eta: 1_800_000_000,
                }
                .encode_log_data(),
            ),
            at(
                tok,
                5,
                1,
                0,
                13,
                P::PqzVerifierCancelled { next }.encode_log_data(),
            ),
            at(
                tok,
                6,
                0,
                0,
                14,
                C::PqzVerifierRevoked {
                    previous: ver,
                    pqzVerifierEpoch: 3,
                }
                .encode_log_data(),
            ),
            at(
                tok,
                7,
                0,
                0,
                15,
                P::PqzVerifierSet {
                    previous: B256::ZERO,
                    next,
                    pqzVerifierEpoch: 4,
                }
                .encode_log_data(),
            ),
        ];
        let mut rows = pay_events(&logs, None);
        assert!(rows.iter().all(client_ingest_accepts));
        let names: Vec<&str> = rows.iter().map(|r| r["event"].as_str().unwrap()).collect();
        assert_eq!(
            names,
            [
                "ConfidentialTransfer",
                "ConfidentialTransferMulti",
                "Unshielded",
                "Unshielded",
                "PqzVerifierProposed",
                "PqzVerifierCancelled",
                "PqzVerifierRevoked",
                "PqzVerifierSet"
            ],
            "PqzVerified is never a row of its own"
        );
        let h = |w: B256| json!(format!("{w:#x}"));
        let joined = json!({"statement_hash": h(sh), "proof_hash": h(ph), "verifier": h(ver), "pqz_verifier_epoch": 2});
        for (i, pos) in [(0, 4), (1, 0), (2, 2)] {
            assert_eq!(
                (&rows[i]["pqz_verified"], rows[i]["tx_index"].as_u64()),
                (&joined, Some(pos)),
                "{}",
                rows[i]
            );
        }
        assert!(
            rows[3]["pqz_verified"].is_null(),
            "another token's verdict joins nothing"
        );
        assert_eq!(
            (rows[0]["entry_ref"].as_str(), rows[0]["from_ua"].as_str()),
            (
                Some(h(B256::repeat_byte(3)).as_str().unwrap()),
                Some(h(ua).as_str().unwrap())
            )
        );
        assert_eq!(
            rows[1]["recipients"],
            json!([h(B256::repeat_byte(0xd2)), h(B256::repeat_byte(0xd3))])
        );
        assert_eq!(
            (rows[2]["amount"].as_str(), rows[2]["recipient"].as_str()),
            (
                Some("9"),
                Some(h(B256::repeat_byte(0x99)).as_str().unwrap())
            )
        );
        assert_eq!(
            (
                rows[4]["alert"].as_bool(),
                rows[4]["eta"].as_u64(),
                rows[4]["next"].as_str()
            ),
            (
                Some(true),
                Some(1_800_000_000),
                Some(h(next).as_str().unwrap())
            )
        );
        assert_eq!(
            (
                rows[6]["alert"].as_bool(),
                rows[6]["pqz_verifier_epoch"].as_u64()
            ),
            (Some(true), Some(3))
        );
        assert!(rows[5]["alert"].is_null() && rows[7]["alert"].is_null());
        let mut state = PqzHealth::default();
        pqz_health(&mut state, &mut rows);
        let st = |r: &Value| {
            (
                r["pqz_last_verdict_at"].as_u64(),
                r["pqz_verifier_epoch"].as_u64(),
                r["pqz_verifier_revoked"].as_bool(),
            )
        };
        assert_eq!(st(&rows[0]), (Some(10), Some(2), Some(false)));
        assert_eq!(st(&rows[2]), (Some(12), Some(2), Some(false)));
        assert_eq!(st(&rows[6]), (Some(12), Some(3), Some(true)), "revoked");
        assert_eq!(
            st(&rows[7]),
            (Some(12), Some(4), Some(false)),
            "a new verifier"
        );
        let mut later = pay_events(
            &[at(
                tok,
                8,
                0,
                0,
                20,
                P::PqzVerifierCancelled { next }.encode_log_data(),
            )],
            None,
        );
        pqz_health(&mut state, &mut later);
        assert_eq!(
            st(&later[0]),
            (Some(12), Some(4), Some(false)),
            "kept across ranges"
        );
        let f = pay_filter(1, 2, vec![tok], None);
        for t in [
            P::PqzVerified::SIGNATURE_HASH,
            P::PqzVerifierProposed::SIGNATURE_HASH,
            P::PqzVerifierSet::SIGNATURE_HASH,
            P::PqzVerifierCancelled::SIGNATURE_HASH,
            C::PqzVerifierRevoked::SIGNATURE_HASH,
            C::ConfidentialTransfer::SIGNATURE_HASH,
            C::ConfidentialTransferMulti::SIGNATURE_HASH,
            C::Unshielded::SIGNATURE_HASH,
        ] {
            assert!(f.topics[0].matches(&t), "{t:#x} not asked");
        }
    }

    /// `UARegistered` of `ua` with a PQZ key `pqz_key` (empty: none).
    fn registered(ua: B256, pqz_key: &[u8]) -> LogData {
        let kem = IUARegistry::KemKey {
            scheme: 0,
            mlkemEk: Default::default(),
            x25519: B256::ZERO,
        };
        IUARegistry::UARegistered {
            ua,
            kind: 0x0131,
            keyData: vec![1u8; 1952].into(),
            attrs: IUARegistry::UAAttrs {
                pqzKey: pqz_key.to_vec().into(),
                pqzPopHash: B256::ZERO,
                kem,
                kemPkHash: B256::ZERO,
                paymentKems: vec![],
            },
            popHash: B256::ZERO,
            pqzPop: Default::default(),
            checkedPop: 1,
            checkedPqzPop: 0,
            checkedKem: 0,
        }
        .encode_log_data()
    }

    /// CTR-UA-0065 (F9, W2): the filter reads every generation of the line and `UARegistered`; `UARegistered` is kept from every
    /// generation, the PQZ key-version events only from the generations that enable `0x0142`, a token's events never from a
    /// registry, nothing from an address off the line.
    #[test]
    fn indexer_reads_every_generation() {
        let (g1, g2, g3, off, tok) = (
            Address::repeat_byte(0x61),
            Address::repeat_byte(0x62),
            Address::repeat_byte(0x63),
            Address::repeat_byte(0x64),
            Address::repeat_byte(0x70),
        );
        let line = Line {
            all: vec![g1, g2, g3],
            pqz: vec![g1, g3],
        };
        let f = pay_filter_with(0, 9, &mut vec![tok], None, &line.all);
        for a in [g1, g2, g3, tok] {
            assert!(f.address.iter().any(|x| *x == a), "{a:#x} read");
        }
        for t in PQZ_KEY_TOPICS {
            assert!(f.topics[0].iter().any(|x| *x == t), "{t:#x}");
        }
        assert!(f.topics[0]
            .iter()
            .any(|x| *x == IUARegistry::UARegistered::SIGNATURE_HASH));
        let (ua1, ua2, ua3) = (
            B256::repeat_byte(1),
            B256::repeat_byte(2),
            B256::repeat_byte(3),
        );
        let added = |ua: B256| {
            IUARegistry::UAPqzKeyAdded {
                ua,
                version: 1,
                pqzKeyHash: B256::repeat_byte(0x99),
                pqzPopHash: B256::ZERO,
                pqzKey: Default::default(),
                sig: Default::default(),
            }
            .encode_log_data()
        };
        let credited = IPqzToken::Credited {
            ua: ua1,
            index: 1,
            keyVersion: 0,
            entryRef: B256::ZERO,
        }
        .encode_log_data();
        let logs = [
            log_at(g1, 1, 0, registered(ua1, &[])),
            log_at(g2, 2, 0, registered(ua2, &[])),
            log_at(g3, 3, 0, registered(ua3, &[])),
            log_at(off, 4, 0, registered(B256::repeat_byte(4), &[])),
            log_at(g1, 5, 0, added(ua1)),
            log_at(g2, 6, 0, added(ua2)),
            log_at(g3, 7, 0, added(ua3)),
            log_at(g3, 8, 0, credited.clone()),
            log_at(tok, 9, 0, credited),
        ];
        let rows = pqz_key_origin(pay_events(&logs, None), &line);
        let got: Vec<(String, String)> = rows
            .iter()
            .map(|r| {
                (
                    r["event"].as_str().unwrap().into(),
                    r["contract"].as_str().unwrap().into(),
                )
            })
            .collect();
        let n = |e: &str, a: Address| (e.to_string(), format!("{a:#x}"));
        assert_eq!(
            got,
            [
                n("UARegistered", g1),
                n("UARegistered", g2),
                n("UARegistered", g3),
                n("UAPqzKeyAdded", g1),
                n("UAPqzKeyAdded", g3),
                n("Credited", tok)
            ]
        );
        assert_eq!(rows[1]["ua"], json!(format!("{ua2:#x}")));
    }

    /// Spec §11.2 (owner P8), §12: a `pqz-mlwe` key hash proven for a second UA on the line (here: first in a newer home through
    /// `setPqzKey` + `storePqzPop`, then in an older home through `register` with its proof) is flagged on the second proof,
    /// across ranges; one owner, an unchecked proof and the same UA's proof are not. `UARegistered` reaches no ingest row.
    #[test]
    fn indexer_duplicate_pqz_hash_flag() {
        let (g1, g3) = (Address::repeat_byte(0x61), Address::repeat_byte(0x63));
        let line = Line {
            all: vec![g1, Address::repeat_byte(0x62), g3],
            pqz: vec![g1, g3],
        };
        let key = vec![0x42u8; 64];
        let hash = B256::from(scaas_ua::key_hash_of(0x0142, &key).unwrap().unwrap());
        let (ua_new, ua_old) = (B256::repeat_byte(0x0a), B256::repeat_byte(0x0b));
        let stored = |ua: B256, version: u64, checked: u8| {
            IUARegistry::UAPqzPopStored {
                ua,
                version,
                checkedPqzPop: checked,
                pqzPop: Default::default(),
            }
            .encode_log_data()
        };
        let rows = |logs: &[Log]| pqz_key_origin(pay_events(logs, None), &line);
        let mut owners = PqzOwners::default();
        // range 1: the newer home (gen 3) owns the hash for `ua_new` (version 1)
        let mut r1 = rows(&[
            log_at(g3, 1, 0, registered(ua_new, &[])),
            log_at(
                g3,
                2,
                0,
                IUARegistry::UAPqzKeyAdded {
                    ua: ua_new,
                    version: 1,
                    pqzKeyHash: hash,
                    pqzPopHash: B256::ZERO,
                    pqzKey: key.clone().into(),
                    sig: Default::default(),
                }
                .encode_log_data(),
            ),
            log_at(g3, 3, 0, stored(ua_new, 1, 0)),
            log_at(g3, 4, 0, stored(ua_new, 1, 1)),
        ]);
        flag_duplicate_pqz(&mut owners, &mut r1);
        assert!(
            r1.iter()
                .all(|r| r["alert"].is_null() && r["event"] != "UARegistered"),
            "one owner: {r1:?}"
        );
        // range 2: the older home (gen 1) proves the same hash for `ua_old` in its `register` (the proof, then `UARegistered`)
        let mut r2 = rows(&[
            log_at(g1, 5, 0, stored(ua_old, 0, 1)),
            log_at(g1, 5, 1, registered(ua_old, &key)),
        ]);
        flag_duplicate_pqz(&mut owners, &mut r2);
        assert_eq!(r2.len(), 1, "UARegistered dropped: {r2:?}");
        assert_eq!(r2[0]["alert"], json!(true), "{r2:?}");
        assert_eq!(
            r2[0]["pqz_key_owned_twice"],
            json!({"pqz_key_hash": format!("{hash:#x}"), "uas": [format!("{ua_new:#x}"), format!("{ua_old:#x}")]})
        );
        // the first owner's own proof again: no flag
        let mut r3 = rows(&[log_at(g3, 6, 0, stored(ua_new, 1, 1))]);
        flag_duplicate_pqz(&mut owners, &mut r3);
        assert!(r3[0]["alert"].is_null());
    }
}
