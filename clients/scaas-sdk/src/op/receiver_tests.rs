// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Spec §7.1's receiver check over every entry that credits a UA (`line::credited`): each 32-byte field of every struct the SDK signs is
//! one it checks, one its own entry checks before a proof, or no credit; and each checked one is refused before it is signed.
use super::*;
use crate::line::{credited, Receiver};
use std::collections::BTreeMap;

const REGISTRY: &str = "0x5ca00000000000000000000000000000000000d4";

fn typed_ops() -> Value {
    let p = "../../smartcontracts/vectors/typed/typed_ops.json";
    let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(p);
    serde_json::from_slice(&std::fs::read(p).unwrap()).unwrap()
}

/// Every `bytes32` field of the struct `of`, a nested struct's under its path.
fn words_of(types: &Value, of: &str, at: &str, out: &mut Vec<String>) {
    for f in types[of].as_array().unwrap() {
        let (ty, name) = (f["type"].as_str().unwrap(), f["name"].as_str().unwrap());
        let one = ty.split('[').next().unwrap();
        if types.get(one).is_some() {
            words_of(types, one, &format!("{at}/{name}"), out);
        } else if one == "bytes32" {
            out.push(format!("{at}/{name}"));
        }
    }
}

/// `(struct, domain kinds, its 32-byte fields)` of every struct: the vectors', and each the entry table names beside them; the two
/// orders `Dex` signs itself are in neither.
fn structs() -> Vec<(String, Vec<String>, Vec<String>)> {
    let v = typed_ops();
    let mut all = BTreeMap::new();
    for (name, r) in v["ops"].as_object().unwrap() {
        let of = r["typeString"].as_str().unwrap().split('(').next().unwrap();
        let mut words = vec![];
        words_of(&r["types"], of, "", &mut words);
        let kinds = r["domains"].as_object().unwrap().keys().cloned().collect();
        all.insert(name.clone(), (kinds, words));
    }
    for r in scaas_ua::wallet::entries::entry_rows() {
        let words = r.fields.split(',').filter_map(|f| {
            let (ty, name) = f.trim().split_once(' ')?;
            ty.starts_with("bytes32").then(|| format!("/{name}"))
        });
        let row = (
            r.kinds.iter().map(|k| k.to_string()).collect::<Vec<_>>(),
            words.collect::<Vec<_>>(),
        );
        all.entry(r.name.to_string()).or_insert(row);
    }
    for (name, kinds, at) in [
        (
            "UATradeOrder",
            &["token", "zether", "pqz"][..],
            "/destination",
        ),
        ("LiquidityOrder", &["dex"], "/recipient"),
    ] {
        let kinds = kinds.iter().map(|k| k.to_string()).collect();
        let was = all.insert(name.into(), (kinds, vec!["/from".into(), at.into()]));
        assert!(was.is_none(), "{name} is in the tables now");
    }
    let row = |(n, (k, w))| (n, k, w);
    all.into_iter().map(row).collect()
}

/// A field of these names is a hash, a number, a key's part, a scope or the signer: no UA anyone pays.
const NO_UA: &[&str] = &[
    "aspRoot",
    "auditorLinkHash",
    "binding",
    "bodyHash",
    "callDataHash",
    "chainUid",
    "changeLeaf",
    "complianceRegistryCodeHash",
    "creditHash",
    "deliveryHash",
    "depositProofHash",
    "documentHash",
    "entriesHash",
    "entryRef",
    "envHash",
    "from",
    "fromUA",
    "implArgsHash",
    "initHash",
    "initcodeHash",
    "key",
    "label",
    "leaf",
    "libCodeHashes",
    "memoHash",
    "next",
    "nullifier",
    "opTag",
    "orderId",
    "originHash",
    "ownTag",
    "params",
    "payId",
    "proofHash",
    "psid",
    "reason",
    "reasonRef",
    "recordId",
    "ref",
    "relayFeeExecutorCodeHash",
    "relayFeeRouterCodeHash",
    "rightPair",
    "root",
    "rpIdHash",
    "salt",
    "scope",
    "siblings",
    "sigmaHash",
    "smartKeyAccountFactoryCodeHash",
    "transferProofHash",
    "wMemo",
    "x",
    "x0",
    "x1",
    "x25519Eph",
    "y",
    "y0",
    "y1",
    "zetherStatementsCodeHash",
];

/// A field of these names is an auditor's id: nothing is credited to it.
const AUDITOR: &[&str] = &["auditor", "auditorUA", "newAuditor", "secondAuditorUA"];

/// The other fields that hold a UA, each with why the shared check does not take it.
const NOT_HERE: &[(&str, &str, &str)] = &[
    // a cancel moves nothing, whatever its order credits
    ("CancelUAOrder", "/order/destination", "cancel"),
    ("CancelUAWrapOrder", "/order/destination", "cancel"),
    // a role, a list, a setting or a record names an account and credits none; what is credited later is checked by its own entry
    ("UACancelGrant", "/account", "setting"),
    ("UAFreeze", "/account", "setting"),
    ("UAGrantRole", "/account", "setting"),
    ("UAOperatorTransfer", "/account", "the debited account"),
    ("UARecordOrder", "/beneficiary", "setting"),
    ("UARecordOrder", "/subject", "setting"),
    ("UARevokeRole", "/account", "setting"),
    ("UASetAllowed", "/accounts", "setting"),
    ("UASetCompliance", "/accounts", "setting"),
    ("UASetConfTaxAccount", "/account", "setting"),
    ("UASetDenied", "/accounts", "setting"),
    ("UASetGrant", "/holder", "setting"),
    ("UASetKycProvider", "/provider", "setting"),
    ("UASetMandate", "/delegate", "setting"),
    ("UASetPayee", "/payee", "setting"),
    ("UASetTaxAccountOf", "/account", "setting"),
    ("UASetTaxAccountOf", "/seller", "setting"),
    ("UASetTaxRecipient", "/taxRecipient", "setting"),
    ("UASetUaAuditor", "/ua", "setting"),
    ("UASetUaAuditorGroup", "/ua", "setting"),
    ("UASetWrapMember", "/account", "setting"),
    ("UATransferAdmin", "/newAdmin", "setting"),
    ("UAUnfreeze", "/account", "setting"),
    // the holder's own account
    ("PqzRollOver", "/ua", "own"),
    ("UAPqzRollOver", "/ua", "own"),
    ("UAPrepareAcc", "/ua", "own"),
    ("UARollOver", "/ua", "own"),
    ("UARollOverBatch", "/uas", "own"),
    ("UARollOverSigned", "/ua", "own"),
    ("UASetRollOverMode", "/ua", "own"),
    ("ZetherPoolDepositHidden", "/statement/depositor", "own"),
    ("ZetherPoolDepositPublic", "/depositor", "own"),
    ("ZetherRollOver", "/ua", "own"),
    ("ZetherSetRollOverMode", "/ua", "own"),
    // the inner fee's beneficiary, which this SDK writes as 0 or as the gateway's own relayer, never a caller's
    ("PqzAuth", "/beneficiary", "written"),
    ("PqzTaxAuth", "/beneficiary", "written"),
    ("PqzSecondAuditorAuth", "/beneficiary", "written"),
    ("PqzTaxSecondAuditorAuth", "/beneficiary", "written"),
    ("UAPqzPayWithTax", "/args/beneficiaryUA", "written"),
    ("UAPqzPoolDepositHidden", "/args/beneficiaryUA", "written"),
    ("UAPqzTransfer", "/args/beneficiaryUA", "written"),
    ("UAPqzTransferCompact", "/args/beneficiaryUA", "written"),
    ("UAPqzTransferSingle", "/args/beneficiaryUA", "written"),
    (
        "UAPqzTransferSingleCompact",
        "/args/beneficiaryUA",
        "written",
    ),
    ("UAPqzUnshield", "/args/beneficiaryUA", "written"),
    ("UAPqzUnshieldUnwrap", "/args/beneficiaryUA", "written"),
    ("UAZetherPayWithTax", "/args/beneficiaryUA", "written"),
    ("UAZetherTransfer", "/args/beneficiaryUA", "written"),
    ("UAZetherTransferCompact", "/args/beneficiaryUA", "written"),
    ("UAZetherTransferSingle", "/args/beneficiaryUA", "written"),
    ("UAZetherUnshield", "/args/beneficiaryUA", "written"),
    ("UAZetherUnshieldUnwrap", "/args/beneficiaryUA", "written"),
    (
        "ZetherPoolDepositHidden",
        "/statement/transfer/beneficiaryUA",
        "written",
    ),
    ("ZetherPoolPayWithTaxCtx", "/p/relayer", "written"),
    // proved: checked by the entry before its proof, so before it is signed. The recipient of an unshield:
    // `pqz_unshield_to_a_derived_recipient`, `zether_unshield_to_a_derived_recipient`
    ("PqzAuth", "/recipient", "proved"),
    ("PqzTaxAuth", "/recipient", "proved"),
    ("PqzSecondAuditorAuth", "/recipient", "proved"),
    ("PqzTaxSecondAuditorAuth", "/recipient", "proved"),
    ("UAPqzUnshield", "/recipient", "proved"),
    ("UAPqzUnshieldUnwrap", "/unwrap/recipient", "proved"),
    ("UAZetherUnshield", "/recipient", "proved"),
    ("UAZetherUnshieldUnwrap", "/unwrap/recipient", "proved"),
    // a confidential transfer reads each recipient's key: none, `ReceiverUnregistered`
    ("PqzAuth", "/to", "proved"),
    ("PqzTaxAuth", "/to", "proved"),
    ("PqzSecondAuditorAuth", "/to", "proved"),
    ("PqzTaxSecondAuditorAuth", "/to", "proved"),
    ("UAPqzPoolDepositHidden", "/args/toUA", "proved"),
    ("UAPqzTransfer", "/args/legs/ua", "proved"),
    ("UAPqzTransferCompact", "/args/legs/ua", "proved"),
    ("UAPqzTransferSingle", "/args/toUA", "proved"),
    ("UAPqzTransferSingleCompact", "/args/toUA", "proved"),
    // a taxed payment reads the terms and the key of each of its three
    ("PqzTaxAuth", "/feePayee", "proved"),
    ("PqzTaxAuth", "/payee", "proved"),
    ("PqzTaxAuth", "/taxAccount", "proved"),
    ("PqzTaxSecondAuditorAuth", "/feePayee", "proved"),
    ("PqzTaxSecondAuditorAuth", "/payee", "proved"),
    ("PqzTaxSecondAuditorAuth", "/taxAccount", "proved"),
    ("UAPqzPayWithTax", "/args/feePayee", "proved"),
    ("UAPqzPayWithTax", "/args/payee", "proved"),
    ("UAPqzPayWithTax", "/args/taxAccount", "proved"),
    ("ZetherPoolPayWithTaxCtx", "/p/feePayee", "proved"),
    ("ZetherPoolPayWithTaxCtx", "/p/payee", "proved"),
    ("ZetherPoolPayWithTaxCtx", "/p/taxAccount", "proved"),
];

/// A build without a kind's feature signs none of its shields.
fn built(kind: &str) -> bool {
    (kind != "zether" || cfg!(feature = "zether")) && (kind != "pqz" || cfg!(feature = "pqz"))
}

/// A struct with a new 32-byte field fails here until the field is in exactly one place: the check itself, a name that holds no UA, or the
/// list of why not.
#[test]
fn every_receiver_is_classified() {
    let (mut seen, mut checked) = (vec![], vec![]);
    for (name, kinds, words) in structs() {
        for at in words {
            let leaf = at.rsplit('/').next().unwrap();
            let not_here = NOT_HERE.iter().any(|(n, f, _)| (*n, *f) == (&name, &at));
            let plain = NO_UA.contains(&leaf) || AUDITOR.contains(&leaf);
            for kind in &kinds {
                if !built(kind) {
                    continue;
                }
                let here = credited(&name, kind, [0; 20]).is_some_and(|(f, _)| f == at);
                assert_eq!(
                    u8::from(here) + u8::from(plain) + u8::from(not_here),
                    1,
                    "{name} ({kind}) {at}: checked {here}, no UA {plain}, listed {not_here}"
                );
                if here {
                    checked.push((name.clone(), kind.clone()));
                }
            }
            if not_here {
                seen.push((name.clone(), at));
            }
        }
    }
    assert_eq!(seen.len(), NOT_HERE.len(), "a listed field no struct has");
    // every struct the check names is a struct, on a kind that signs it
    for (name, kinds, _) in structs() {
        for kind in kinds.into_iter().filter(|k| built(k)) {
            let here = credited(&name, &kind, [0; 20]).is_some();
            let was = checked.contains(&(name.clone(), kind.clone()));
            assert_eq!(here, was, "{name} ({kind}): its field is no field of it");
        }
    }
}

fn draft(t: &T, name: &'static str, kind: &'static str, message: Value) -> Draft {
    let mut d = cancel(t, "token", TOKEN, "5", "0");
    (d.name, d.kind, d.message) = (name, kind, message);
    if name.starts_with("Wrap") {
        d.signer = payer(t);
    }
    d
}

/// The struct's message out of the vectors (`UAMetaTransfer`'s has none there), signed by the key of this file, `to` at the field.
fn message(t: &T, name: &str, at: &str, to: &str) -> Value {
    let until = t.chain.lock().unwrap().timestamp + 3600;
    let mut m = match name {
        "UAMetaTransfer" => typed_ops()["ops"]["UAPayWithTax"]["message"]["payment"].clone(),
        n => typed_ops()["ops"][n]["message"].clone(),
    };
    let from = match name.starts_with("Wrap") {
        true => evm_address(),
        false => ua(),
    };
    for e in ["", "/payment"] {
        if m.pointer(&format!("{e}/from")).is_some() {
            *m.pointer_mut(&format!("{e}/from")).unwrap() = json!(from);
            *m.pointer_mut(&format!("{e}/validUntil")).unwrap() = json!(until.to_string());
        }
    }
    if m.get("chainUid").is_some() {
        m["chainUid"] = json!(uid());
    }
    *m.pointer_mut(at).unwrap() = json!(to);
    m
}

/// `ua`'s account of the PQZ token at [`TOKEN`]: the token's words as `psid` and its key's class name them, `ua`'s key proven or not.
#[cfg(feature = "pqz")]
fn pqz_account(t: &T, ua: &str, psid: [u8; 32], (own, offchain): (bool, bool), key: Option<bool>) {
    use crate::confidential::pqz::ns;
    use crate::confidential::words::{be, map_slot, pad};
    let layout = scaas_ua::facade::pqz::STATE_LAYOUT;
    let byte = |label| layout.iter().find(|r| r.0 == label).unwrap().3;
    let mut slot0 = [0u8; 32];
    slot0[31 - byte("pqzVerifyMode")] = u8::from(offchain);
    slot0[31 - byte("pqzOwnKey")] = u8::from(own);
    let ua: [u8; 32] = unhex(ua).unwrap().try_into().unwrap();
    // `UAStore.Layout`: `pqzKey` 2, `pqzVersions` 17; `scopedKey` 20, `scopedVersions` 24, by the UA and the scope
    let maps = [2, 17, 20, 24].map(|n| map_slot(&ua, &be(n)));
    let scope = if own {
        pad(&addr20(TOKEN).unwrap())
    } else {
        [0; 32]
    };
    let (keys, versions) = match offchain {
        true => (map_slot(&scope, &maps[2]), map_slot(&scope, &maps[3])),
        false => (maps[0], maps[1]),
    };
    let pointer = "0x5ca00000000000000000000000000000000000e5";
    let mut record = pad(&addr20(pointer).unwrap());
    record[11] = u8::from(key == Some(true));
    // `latest(64) ‖ current(64)` from the low end
    let mut latest = [0u8; 32];
    (latest[23], latest[31]) = (3, 4);
    let mut c = t.chain.lock().unwrap();
    c.storage.clear();
    let mut put = |who: &str, slot: [u8; 32], w: [u8; 32]| {
        c.storage.insert((who.into(), hex(&slot)), hex(&w));
    };
    put(TOKEN, ns("disclosureMode"), slot0);
    put(TOKEN, ns("psid"), psid);
    put(REGISTRY, versions, latest);
    if key.is_some() {
        put(REGISTRY, map_slot(&be(3), &keys), record);
    }
    let code = vec![0u8; scaas_ua::facade::pqz::pqz_set().pk_len + 1];
    c.code.insert(pointer.into(), hex(&code));
}

async fn registered() -> T {
    setup(0, |p, _| p.registry = Some(REGISTRY.into())).await
}

/// What the entry of `name` on a token of `kind` takes, stated here by the contract's rule and not read from [`credited`], which it holds
/// to it: a shield of a confidential token an account of that token, a wrap, an unwrap and a mint a UA alone, any other a payee.
fn stated(name: &str, kind: &str) -> Receiver {
    match (name, kind) {
        #[cfg(feature = "zether")]
        ("UAShield" | "WrapShield", "zether") => Receiver::ZetherAccount,
        #[cfg(feature = "pqz")]
        ("UAShield" | "WrapShield", "pqz") => Receiver::PqzAccount(addr20(TOKEN).unwrap().into()),
        ("WrapToUA" | "UAUnwrapToUA" | "UAMintToUA", _) => Receiver::Derived,
        _ => Receiver::Payee,
    }
}

/// Each entry of the check, on every kind its struct is signed in: a receiver the entry refuses is refused before anything is read of the
/// lane, signed, kept or sent, by the name the contract's rule has; the receivers it takes prepare, so nothing more is asked.
#[tokio::test(flavor = "multi_thread")]
async fn a_credit_is_refused_before_it_is_signed() {
    let t = registered().await;
    let receiver = format!("0x{}", "c7".repeat(32));
    let native = format!("0x{:0>64}", &OTHER[2..]);
    let mut rows = 0;
    for (name, kinds, _) in structs() {
        // the two orders `Dex` signs itself are its own test's
        if ["UATradeOrder", "LiquidityOrder"].contains(&name.as_str()) {
            continue;
        }
        let name: &'static str = name.leak();
        for kind in kinds {
            let kind: &'static str = kind.leak();
            let Some((at, _)) = credited(name, kind, addr20(TOKEN).unwrap()) else {
                continue;
            };
            let of = stated(name, kind);
            rows += 1;
            let ask = |to: &str| {
                let d = draft(&t, name, kind, message(&t, name, at, to));
                async { code(Op::prepare(&t.sdk, d).await) }
            };
            let is = |kind| fake_chain::holds(&t.chain, REGISTRY, &receiver, kind);
            is(None);
            assert_eq!(
                ask(&receiver).await,
                "ReceiverUnregistered",
                "{name} {kind}"
            );
            let (takes, refuses): (&[u16], &[u16]) = match of {
                Receiver::Payee | Receiver::Derived => {
                    (&[0x0101, 0x0120, 0x0141], &[0x0140, 0x0142])
                }
                #[cfg(feature = "zether")]
                Receiver::ZetherAccount => (&[0x0141], &[0x0101, 0x0142]),
                // its key decides, the next test's
                #[cfg(feature = "pqz")]
                Receiver::PqzAccount(_) => (&[], &[]),
            };
            for k in refuses {
                is(Some(*k));
                let got = ask(&receiver).await;
                assert_eq!(got, "ReceiverKindNotAccepted", "{name} {kind} {k:#06x}");
            }
            for k in takes {
                is(Some(*k));
                assert_eq!(ask(&receiver).await, "Ok", "{name} {kind} {k:#06x}");
            }
            let of_native = match of {
                Receiver::Payee => "Ok",
                _ => "ReceiverUnregistered",
            };
            assert_eq!(ask(&native).await, of_native, "{name} {kind}: a native id");
        }
    }
    let built = usize::from(cfg!(feature = "zether")) + usize::from(cfg!(feature = "pqz"));
    // UAMetaTransfer, UAPayWithTax, UAPayeeFee, UARelayFee, UAWrapOrder, WrapToUA and UAUnwrapToUA on three kinds each, one of
    // UAPayUnderMandate, UAMintToUA and UAOperatorTransfer, and a build's two shields a kind
    assert_eq!(rows, 7 * 3 + 3 + 2 * built);
    assert_eq!(signs(&t), 0, "nothing signed");
    assert!(state::rows(&t.sdk).await.unwrap().is_empty());
    assert!(t.chain.lock().unwrap().sent.is_empty(), "nothing sent");
}

/// CTR-UA-0073: a contract serves its env's registry generation and the ones before it. A receiver is asked of the registry of the
/// contract whose transfer credits it, the token the message names where the signed contract pays in another one's units: a UA held only
/// in a later generation is refused with nothing signed or sent, whatever the chain profile's registry and the signed contract's know;
/// in that generation or an earlier one it passes, and on the newest generation as before.
#[tokio::test(flavor = "multi_thread")]
async fn a_receiver_is_asked_of_the_registry_of_the_contract_that_credits_it() {
    const LINE: [&str; 3] = [
        "0x5ca00000000000000000000000000000000000d2",
        "0x5ca00000000000000000000000000000000000d3",
        REGISTRY,
    ];
    let t = registered().await;
    let receiver = format!("0x{}", "c7".repeat(32));
    let (mut signed, mut named) = (0, 0);
    for (name, kinds, _) in structs() {
        // the two orders `Dex` signs itself are its own test's
        if ["UATradeOrder", "LiquidityOrder"].contains(&name.as_str()) {
            continue;
        }
        let name: &'static str = name.leak();
        for kind in kinds {
            let kind: &'static str = kind.leak();
            let Some((at, _)) = credited(name, kind, addr20(TOKEN).unwrap()) else {
                continue;
            };
            let of = match stated(name, kind) {
                #[cfg(feature = "zether")]
                Receiver::ZetherAccount => 0x0141,
                // its key is read on the same registry: the next test's
                #[cfg(feature = "pqz")]
                Receiver::PqzAccount(_) => continue,
                _ => 0x0101,
            };
            let m = message(&t, name, at, &receiver);
            let pays = match name {
                "UAUnwrapToUA" => Some("/underlying"),
                "UAPayUnderMandate" => Some("/token"),
                "UAWrapOrder" => Some("/wrappedToken"),
                _ => None,
            };
            let by = pays.map(|p| m.pointer(p).unwrap().as_str().unwrap().to_owned());
            match &by {
                Some(b) => {
                    assert_ne!(b.to_ascii_lowercase(), TOKEN, "{name}");
                    named += 1;
                }
                None => signed += 1,
            }
            for (serves, held, want) in [
                (2, 3, "ReceiverUnregistered"),
                (1, 2, "ReceiverUnregistered"),
                (2, 2, "Ok"),
                (2, 1, "Ok"),
                (3, 3, "Ok"),
            ] {
                let ua = (receiver.as_str(), held, of);
                // the signed contract would say otherwise
                let other = if want == "Ok" { 1 } else { 3 };
                fake_chain::serves(&t.chain, &LINE, (TOKEN, other), ua);
                let by = by.as_deref().unwrap_or(TOKEN);
                fake_chain::serves(&t.chain, &LINE, (by, serves), ua);
                let d = draft(&t, name, kind, m.clone());
                let got = code(Op::prepare(&t.sdk, d).await);
                assert_eq!(got, want, "{name} {kind}: {serves} for {held}");
            }
        }
    }
    assert!(signed > 0 && named == 3 + 1 + 3, "{signed} {named}");
    // a contract that names no registry, or has no such view, knows no UA
    let d = || {
        draft(
            &t,
            "UAMetaTransfer",
            "token",
            message(&t, "UAMetaTransfer", "/to", &receiver),
        )
    };
    assert_eq!(code(Op::prepare(&t.sdk, d()).await), "Ok");
    let view = fake_chain::keccak_hex(b"registry()")[..10].to_owned();
    for says in ["", &"0".repeat(64)] {
        let row = (TOKEN.to_owned(), view.clone(), format!("0x{says}"));
        t.chain.lock().unwrap().answers.insert(0, row);
        assert_eq!(code(Op::prepare(&t.sdk, d()).await), "ReceiverUnregistered");
    }
    assert_eq!(signs(&t), 0, "nothing signed");
    assert!(t.chain.lock().unwrap().sent.is_empty(), "nothing sent");
}

/// `PqzCore._creditKey`: a shield credits a UA whose key of the token's class is usable there, whatever the UA's kind; on a PQZH token a
/// single-key holder alone.
#[cfg(feature = "pqz")]
#[tokio::test(flavor = "multi_thread")]
async fn a_pqz_shield_asks_for_the_key_the_token_reads() {
    let t = registered().await;
    let receiver = format!("0x{}", "c7".repeat(32));
    let set = scaas_ua::facade::pqz::pqz_set();
    let (pqzl, other) = (set.pqzl_id, [7; 32]);
    let unregistered = "ReceiverUnregistered";
    let mut rows = vec![
        // the registry's own key: proven
        (0x0101, pqzl, (false, false), Some(true), "Ok"),
        (0x0101, pqzl, (false, false), Some(false), unregistered),
        (0x0101, pqzl, (false, false), None, unregistered),
        // an `OFFCHAIN` token reads the scoped record, shared or its own, proven or not
        (0x0101, pqzl, (false, true), Some(false), "Ok"),
        (0x0101, pqzl, (true, true), Some(false), "Ok"),
        (0x0101, pqzl, (true, true), None, unregistered),
        // PQZL asks nothing of the kind
        (0x0120, pqzl, (false, false), Some(true), "Ok"),
        // another set's token: the key it reads must be there, its length and kinds are the contract's to check
        (0x0101, other, (false, false), Some(true), "Ok"),
        (0x0101, other, (false, false), Some(false), unregistered),
    ];
    if let Some(pqzh) = set.pqzh_id {
        let group = "ReceiverKindNotAccepted";
        rows.push((0x0130, pqzh, (false, false), Some(true), "Ok"));
        rows.push((0x0120, pqzh, (false, false), Some(true), group));
    }
    for name in ["UAShield", "WrapShield"] {
        for (kind, psid, mode, key, want) in &rows {
            fake_chain::holds(&t.chain, REGISTRY, &receiver, Some(*kind));
            pqz_account(&t, &receiver, *psid, *mode, *key);
            let d = draft(&t, name, "pqz", message(&t, name, "/toUA", &receiver));
            let got = code(Op::prepare(&t.sdk, d).await);
            assert_eq!(got, *want, "{name} {kind:#06x} {mode:?} {key:?}");
        }
        // a key of another length is no key of this set
        pqz_account(&t, &receiver, pqzl, (false, false), Some(true));
        for c in t.chain.lock().unwrap().code.values_mut() {
            c.push_str("00");
        }
        let d = draft(&t, name, "pqz", message(&t, name, "/toUA", &receiver));
        assert_eq!(code(Op::prepare(&t.sdk, d).await), unregistered, "{name}");
    }
}

/// A chain profile that names no registry answers nothing about a UA: refused, as every read of the line is; a native id is asked of
/// nobody.
#[tokio::test(flavor = "multi_thread")]
async fn no_registry_takes_no_derived_receiver() {
    let t = setup(0, |_, _| {}).await;
    let receiver = format!("0x{}", "c7".repeat(32));
    let native = format!("0x{:0>64}", &OTHER[2..]);
    for (to, want) in [(&receiver, "ReceiverUnregistered"), (&native, "Ok")] {
        let d = draft(
            &t,
            "UAMetaTransfer",
            "token",
            message(&t, "UAMetaTransfer", "/to", to),
        );
        assert_eq!(code(Op::prepare(&t.sdk, d).await), want);
    }
}
