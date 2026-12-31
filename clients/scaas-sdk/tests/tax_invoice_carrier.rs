// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! An invoice's carrier through the SDK (CLI-SDK-0043, CLI-SDK-0044, CLI-SDK-0045): the rows of `smartcontracts/vectors/qr/` as a
//! text and as a chat's parts, each refusal by the format's name beside its control, and no request, no store and no key by
//! either call. UNAUDITED.
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::expect_used,
    clippy::panic
)]

#[path = "common/fake_chain.rs"]
mod fake_chain;
#[path = "common/pqz_world.rs"]
mod pqz_world;
#[path = "common/tax_world.rs"]
mod tax_world;

use pqz_world::*;
use scaas_sdk::confidential::{CarriedInvoice, InvoiceCarrier, InvoiceSignature, InvoiceSigner};
use scaas_sdk::tax::invoice::{InvoiceReference, IssuedInvoice, TaxInvoice};
use serde_json::{json, Value};
use tax_world::*;

/// The first row of the vectors' chain-key table.
const CHAIN: &str = "avalanche-mainnet";

fn file(name: &str) -> Value {
    let dir = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../smartcontracts/vectors/qr/"
    );
    serde_json::from_slice(&std::fs::read(format!("{dir}{name}")).unwrap()).unwrap()
}

fn text(v: &Value) -> InvoiceCarrier {
    InvoiceCarrier::Text {
        text: v.as_str().unwrap().into(),
    }
}

fn chat(v: &Value) -> InvoiceCarrier {
    InvoiceCarrier::Chat {
        parts: serde_json::from_value(v.clone()).unwrap(),
    }
}

/// The world whose one chain is the vectors' own.
async fn world() -> World {
    let row = file("chain_keys.json")["rows"][0].clone();
    let named = scaas_rpc::Class::Named;
    world_with(1, named, scaas_rpc::Policy::Failover, |p| {
        p.key = CHAIN.into();
        p.chain_id = Some(row["chain_id"].as_str().unwrap().parse().unwrap());
        p.chain_uid = row["chain_uid"].as_str().unwrap().into();
    })
    .await
}

/// The request of a row as the invoice it is.
fn of_row(r: &Value) -> TaxInvoice {
    let s = |k: &str| r[k].as_str().map(String::from);
    TaxInvoice {
        chain_uid: s("chain_uid").unwrap(),
        token: s("token").unwrap(),
        to: s("to").unwrap(),
        payer: s("payer"),
        amount: s("amount"),
        tax_rate_ppm: s("tax_rate_ppm").map(|x| x.parse().unwrap()),
        tax_amount: s("tax_amount"),
        reference: r["meta"].as_object().map(|m| InvoiceReference {
            salt: m["salt"].as_str().unwrap().into(),
            pay_no: m["pay_no"].as_str().unwrap().into(),
        }),
        valid_until: s("valid_until").map(|x| x.parse().unwrap()),
    }
}

/// Every row of the vectors: an invoice reads to its fields and is written to the same bytes, in both carriers; another path is
/// refused by name. Nothing is asked, whatever a carrier holds.
#[tokio::test(flavor = "multi_thread")]
async fn carrier_vectors_each_way_and_nothing_asked() {
    let w = world().await;
    let cf = w.s.confidential();
    let from = log(&w.nodes[0]).len();
    let (mut read, mut signed) = (0, 0);
    for row in file("pay_request.json")["rows"].as_array().unwrap() {
        let id = &row["id"];
        let both = [
            cf.tax_invoice_read(CHAIN.into(), text(&row["text"])),
            cf.tax_invoice_read(CHAIN.into(), chat(&row["parts"])),
        ];
        if row["request"]["payment"] != "amount-hidden" {
            for r in both {
                let want = if row["request"]["chain_id"] == "43114" {
                    "QrNotBuilt"
                } else {
                    "ChainProfileMismatch"
                };
                assert_eq!(r.unwrap_err().code(), want, "{id}");
            }
            continue;
        }
        let [t, c] = both.map(Result::unwrap);
        let whole = row["text"].as_str().unwrap().to_string();
        let f = cf.tax_invoice_read(CHAIN.into(), InvoiceCarrier::File { text: whole });
        assert_eq!(f.unwrap(), t, "{id}: a file");
        assert!(!t.from_chat && c.from_chat, "{id}");
        assert_eq!((&t.invoice, t.signature), (&c.invoice, c.signature), "{id}");
        assert_eq!(t.invoice.invoice, of_row(&row["request"]), "{id}");
        let there = row["signature"].is_object();
        let want = if there {
            InvoiceSignature::Present
        } else {
            InvoiceSignature::Absent
        };
        assert_eq!(t.signature, want, "{id}");
        assert_eq!(t.invoice.signed.is_some(), there, "{id}");
        if let Some(s) = &t.invoice.signed {
            assert_eq!(json!(s.kind), row["kind"], "{id}");
            // the signature is over the digest the vectors state: the check takes it
            let buyer = t.invoice.invoice.payer.clone().unwrap_or(hx(&ua(1)));
            let ok = cf.pqz_tax_invoice_check(CHAIN.into(), buyer, t.invoice.clone());
            assert!(ok.await.unwrap().signed, "{id}");
            signed += 1;
        }
        let made = cf.tax_invoice_carrier(CHAIN.into(), t.invoice).unwrap();
        assert_eq!(json!(made.parts), row["parts"], "{id}");
        assert_eq!(json!(made.text), row["text"], "{id}");
        assert_eq!(made.readable.is_some(), row["readable"].is_string(), "{id}");
        if let Some(line) = made.readable {
            assert_eq!(json!(line), row["readable"], "{id}");
            let back = cf.tax_invoice_read(CHAIN.into(), text(&json!(line)));
            assert_eq!(back.unwrap().invoice.invoice, of_row(&row["request"]));
        }
        read += 1;
    }
    assert!(read >= 13 && signed >= 6, "the control: {read} {signed}");
    // the refusals of the format, through the SDK, by their own names
    let mut refused = 0;
    for row in file("negative.json")["rows"].as_array().unwrap() {
        // a row's text is a file's, its readable line a paste
        let c = match (row["text"].as_str(), &row["readable"]) {
            (Some(t), _) => InvoiceCarrier::File { text: t.into() },
            (None, l) if l.is_string() => text(l),
            _ => chat(&row["parts"]),
        };
        let r = cf.tax_invoice_read(CHAIN.into(), c);
        assert_eq!(
            json!(r.unwrap_err().code()),
            row["refused"],
            "{}",
            row["id"]
        );
        refused += 1;
    }
    assert!(refused > 130, "the control: {refused}");
    assert_eq!(log(&w.nodes[0]).len(), from, "nothing asked");
}

/// What the reader says of a signature: there, not there, one it has no check for; never that it is good. One over other fields is
/// refused, and so is one no key of the payee's made.
#[tokio::test(flavor = "multi_thread")]
async fn carrier_says_a_signature_is_there_and_never_that_it_holds() {
    let w = world().await;
    let cf = w.s.confidential();
    let rows = file("pay_request.json");
    let rows = rows["rows"].as_array().unwrap();
    let row = rows.iter().find(|r| r["id"] == "invoice signed, neither");
    let row = row.unwrap();
    let read = |c| cf.tax_invoice_read(CHAIN.into(), c);
    let good: CarriedInvoice = read(chat(&row["parts"])).unwrap();
    // the row with its signature changed by `f`, a whole carrier again: its parts name its info part by its hash
    let bytes: Vec<Vec<u8>> = (row["parts"].as_array().unwrap().iter())
        .map(|p| unhex(p.as_str().unwrap()))
        .collect();
    let with = |f: &dyn Fn(&mut scaas_qr::PayeeSignature)| {
        let mut p = scaas_qr::Payload::from_parts(&bytes).unwrap();
        f(p.signature.as_mut().unwrap());
        let parts = p.parts(scaas_qr::DATA).unwrap();
        read(chat(&json!(parts
            .iter()
            .map(|b| hx(b))
            .collect::<Vec<_>>())))
    };
    assert_eq!(with(&|_| ()).unwrap(), good, "the control");
    // a signature changed in its last byte is still a signature that is there, and the check refuses it
    let bad = with(&|s| *s.sig.signature.last_mut().unwrap() ^= 1).unwrap();
    assert_eq!(bad.signature, InvoiceSignature::Present);
    let c = cf.pqz_tax_invoice_check(CHAIN.into(), hx(&ua(1)), bad.invoice);
    assert_eq!(c.await.unwrap_err().code(), "QrSignatureInvalid");
    // one there is no check for: no key bytes, and a group's with its members'
    let member = scaas_qr::Member {
        index: 0,
        sig: vec![1],
        members: vec![],
    };
    for none in [
        with(&|s| s.sig.key_data.clear()),
        with(&|s| s.sig.members.push(member.clone())),
    ] {
        let none = none.unwrap();
        assert_eq!(none.signature, InvoiceSignature::Uncheckable);
        assert!(none.invoice.signed.is_none() && none.invoice.invoice == good.invoice.invoice);
    }
    // over another digest than the fields'
    let r = with(&|s| s.digest = [7; 32]);
    assert_eq!(r.unwrap_err().code(), "QrDigestMismatch");
    assert_eq!(read(chat(&row["parts"])).unwrap(), good, "the control");
    // no carrier of a signature that is not the payee's
    let mut forged = good.invoice.clone();
    forged.invoice.amount = Some("7".into());
    let r = cf.tax_invoice_carrier(CHAIN.into(), forged.clone());
    assert_eq!(r.unwrap_err().code(), "QrSignatureInvalid");
    forged.signed = None;
    assert!(cf.tax_invoice_carrier(CHAIN.into(), forged).is_ok());
}

/// The seller's own invoice, issued, carried and read back by a buyer's device as it was; signed by its payee alone.
#[tokio::test(flavor = "multi_thread")]
async fn carrier_of_an_issued_invoice_is_read_back() {
    let w = one_node().await;
    let cf = w.s.confidential();
    // the time once: an invoice of the same fields is the same invoice, whenever it is made
    let until = now() + 3_600;
    let of = |to: u32| TaxInvoice {
        chain_uid: fake_chain::uid(),
        token: TOKEN.into(),
        to: hx(&ua(to)),
        payer: Some(hx(&ua(1))),
        amount: Some("100".into()),
        tax_rate_ppm: Some(100_000),
        tax_amount: None,
        reference: Some(InvoiceReference {
            salt: hx(&[5; 32]),
            pay_no: hx(&[6; 32]),
        }),
        valid_until: Some(until),
    };
    let from = log(&w.nodes[0]).len();
    let by = |key: u32| InvoiceSigner::Holder {
        key: signer(&w.seed, key),
    };
    let sign = |key: u32, i: TaxInvoice| cf.tax_invoice_sign("local".into(), by(key), i);
    let issued: IssuedInvoice = sign(0, of(0)).await.unwrap();
    assert_eq!(issued.invoice, of(0));
    let c = cf.tax_invoice_carrier("local".into(), issued.clone());
    let c = c.unwrap();
    let again = cf.tax_invoice_carrier("local".into(), issued.clone());
    assert_eq!(again.unwrap(), c, "the same bytes for the same invoice");
    let chat = InvoiceCarrier::Chat { parts: c.parts };
    let r = cf.tax_invoice_read("local".into(), chat).unwrap();
    assert_eq!((r.invoice, r.from_chat), (issued, true));
    // the refusals, each beside the control above
    assert_eq!(sign(1, of(0)).await.unwrap_err().code(), "Argument");
    let late = TaxInvoice {
        valid_until: Some(now() - 1),
        ..of(0)
    };
    assert_eq!(sign(0, late).await.unwrap_err().code(), "QrExpired");
    let far = TaxInvoice {
        chain_uid: hx(&[7; 32]),
        ..of(0)
    };
    assert_eq!(
        sign(0, far.clone()).await.unwrap_err().code(),
        "QrTokenNotAllowed"
    );
    let far = IssuedInvoice {
        invoice: far,
        signed: None,
    };
    let r = cf.tax_invoice_carrier("local".into(), far);
    assert_eq!(r.unwrap_err().code(), "ChainProfileMismatch");
    assert_eq!(log(&w.nodes[0]).len(), from, "nothing asked");
}

/// The bounds of a chat's parts: the count and each part's length, before a byte of hex is read; one form of the hex.
#[tokio::test(flavor = "multi_thread")]
async fn carrier_bounds_a_chats_parts() {
    let w = world().await;
    let cf = w.s.confidential();
    let read = |parts: Vec<String>| {
        let r = cf.tax_invoice_read(CHAIN.into(), InvoiceCarrier::Chat { parts });
        r.map(|_| ()).map_err(|e| e.code().to_string())
    };
    let rows = file("pay_request.json");
    let rows = rows["rows"].as_array().unwrap();
    let row = rows.iter().find(|r| r["id"] == "invoice, a rate").unwrap();
    let one: Vec<String> = serde_json::from_value(row["parts"].clone()).unwrap();
    assert_eq!(read(one.clone()), Ok(()), "the control");
    let part = |n: usize| format!("0x{}", "00".repeat(n));
    let refused = |parts, why: &str| assert_eq!(read(parts), Err(why.to_string()));
    refused(vec![part(scaas_qr::PART)], "QrMalformed");
    refused(vec![part(scaas_qr::PART + 1)], "QrTooLarge");
    refused(vec![String::from("0x"); scaas_qr::LINES + 1], "QrTooLarge");
    refused(
        vec![one[0].to_uppercase().replace("0X", "0x")],
        "QrNotCanonical",
    );
    refused(vec![one[0][2..].to_string()], "QrMalformed");
    refused(vec!["0xzz".into()], "QrMalformed");
    refused(vec![], "QrMalformed");
}
