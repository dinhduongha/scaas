// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! PTX-0015, the buyer's side of an invoice over its decoded fields and the result of its signature check. The cases that need the
//! payment request's bytes (a field changed after signing, the digest) wait for the format's own code. Every refusal is beside
//! the control that builds.
#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]
use scaas_sdk::tax::invoice::*;
use scaas_sdk::tax::TaxClassView;
use scaas_sdk::SdkError;

const NOW: u64 = 1_800_000_000;
const TOKEN: &str = "0x5ca00000000000000000000000000000000000c2";

fn w(b: u8) -> String {
    format!("0x{}", format!("{b:02x}").repeat(32))
}

fn t1(id: u8, rate: u32) -> TaxClassView {
    class(id, rate, 0, rate, 0)
}

fn class(id: u8, rate_min_ppm: u32, floor: u64, rate_max_ppm: u32, cap: u64) -> TaxClassView {
    TaxClassView {
        id,
        retired: false,
        mode: Some(1),
        rate_min_ppm,
        floor,
        rate_max_ppm,
        cap,
    }
}

/// Classes 1 = 8 %, 2 = 10 %, 3 = 5 % to 9 %, 4 retired; a scale of 1.
fn token() -> InvoiceToken {
    InvoiceToken {
        chain_uid: w(1),
        token: TOKEN.into(),
        buyer: w(9),
        classes: vec![
            t1(1, 80_000),
            t1(2, 100_000),
            TaxClassView {
                retired: true,
                ..t1(4, 80_000)
            },
        ],
        shield_scale: "1".into(),
    }
}

fn invoice() -> TaxInvoice {
    TaxInvoice {
        chain_uid: w(1),
        token: TOKEN.into(),
        to: w(2),
        payer: None,
        amount: Some("1000".into()),
        tax_rate_ppm: Some(80_000),
        tax_amount: None,
        reference: None,
        valid_until: None,
    }
}

fn choice() -> InvoiceChoice {
    InvoiceChoice::default()
}

fn in_class(id: u8) -> InvoiceChoice {
    InvoiceChoice {
        pay: Some(TaxChoice::Class { id }),
        ..choice()
    }
}

fn code<T: std::fmt::Debug>(r: Result<T, SdkError>) -> String {
    r.map_or_else(|e| e.code().to_string(), |x| format!("Ok {x:?}"))
}

/// `i` with its seller's signature found good.
fn signed(i: &TaxInvoice) -> CheckedInvoice {
    CheckedInvoice {
        invoice: i.clone(),
        signed: true,
    }
}

/// `(class, net, tax)` of the payment.
fn built(i: &TaxInvoice, t: &InvoiceToken, c: &InvoiceChoice) -> (Option<u8>, u64, u64) {
    let p = invoice_payment(&signed(i), t, c, NOW).unwrap();
    (p.class, p.net, p.tax)
}

fn refused(i: &TaxInvoice, t: &InvoiceToken, c: &InvoiceChoice) -> String {
    code(invoice_payment(&signed(i), t, c, NOW))
}

#[test]
fn tax_invoice() {
    let (t, i, c) = (token(), invoice(), choice());
    assert_eq!(built(&i, &t, &c), (Some(1), 1_000, 80));
    assert!(invoice_payment(&signed(&i), &t, &c, NOW).unwrap().signed);

    // without a signature only once the person confirmed it; a wrong one never comes here (`taxpay_invoice_checked_by_review`)
    let confirmed = InvoiceChoice {
        unsigned_confirmed: true,
        ..choice()
    };
    let unsigned = CheckedInvoice {
        signed: false,
        ..signed(&i)
    };
    assert!(!invoice_offer(&unsigned, &t, NOW).unwrap().signed);
    let none = invoice_payment(&unsigned, &t, &c, NOW);
    assert_eq!(code(none), "InvoiceUnsigned");
    let p = invoice_payment(&unsigned, &t, &confirmed, NOW).unwrap();
    assert!(!p.signed);

    // the expiry on a fixed clock
    let until = |v| TaxInvoice {
        valid_until: v,
        ..i.clone()
    };
    assert_eq!(built(&until(Some(NOW)), &t, &c).0, Some(1));
    assert_eq!(refused(&until(Some(NOW - 1)), &t, &c), "QrExpired");
    assert_eq!(refused(&until(Some(0)), &t, &c), "QrMalformed");

    // the reference's commitment
    let with = |salt: String| TaxInvoice {
        reference: Some(InvoiceReference { salt, pay_no: w(7) }),
        ..i.clone()
    };
    let want = scaas_ua::pay::meta_pay_id_v3(&scaas_ua::pay::PayMeta {
        salt: [6; 32],
        pay_no: [7; 32],
        save: false,
        schema: 0,
        body: vec![],
    })
    .unwrap();
    let hex: String = want.iter().map(|b| format!("{b:02x}")).collect();
    let p = invoice_payment(&signed(&with(w(6))), &t, &c, NOW).unwrap();
    assert_eq!(p.pay_id, Some(format!("0x{hex}")));
    assert_eq!(refused(&with(w(0)), &t, &c), "QrMalformed");

    // another chain, token or payer
    for (bad, name) in [
        (
            TaxInvoice {
                chain_uid: w(3),
                ..i.clone()
            },
            "QrTokenNotAllowed",
        ),
        (
            TaxInvoice {
                token: TOKEN.replace("c2", "c3"),
                ..i.clone()
            },
            "QrTokenNotAllowed",
        ),
        (
            TaxInvoice {
                payer: Some(w(8)),
                ..i.clone()
            },
            "QrPayerMismatch",
        ),
        (
            TaxInvoice {
                tax_rate_ppm: Some(1_000_001),
                ..i.clone()
            },
            "QrMalformed",
        ),
    ] {
        assert_eq!(refused(&bad, &t, &c), name);
    }
    let mine = TaxInvoice {
        payer: Some(w(9)),
        ..i.clone()
    };
    assert_eq!(built(&mine, &t, &c).0, Some(1));

    // no live class: a tax field, or a reference alone, is refused; without either the untaxed payment is what is left
    let none = InvoiceToken {
        classes: vec![token().classes.remove(2)],
        ..token()
    };
    let bare = TaxInvoice {
        tax_rate_ppm: None,
        ..i.clone()
    };
    let untaxed = InvoiceChoice {
        pay: Some(TaxChoice::Untaxed),
        ..choice()
    };
    assert_eq!(refused(&i, &none, &c), "QrFieldUnknown");
    let meta_only = TaxInvoice {
        tax_rate_ppm: None,
        ..with(w(6))
    };
    assert_eq!(refused(&meta_only, &none, &untaxed), "QrFieldUnknown");
    assert_eq!(built(&bare, &none, &untaxed), (None, 1_000, 0));
}

/// OPL-0010, 6: an invoice has no field that says its signature is valid, so a caller cannot hand one over.
#[test]
fn tax_invoice_claims_no_check() {
    let form = serde_json::to_value(invoice()).unwrap();
    assert!(serde_json::from_value::<TaxInvoice>(form.clone()).is_ok());
    assert_eq!(form.get("signature"), None);
    for claim in ["signature", "signed"] {
        let mut form = form.clone();
        form[claim] = "Valid".into();
        assert!(serde_json::from_value::<TaxInvoice>(form).is_err());
    }
}

#[test]
fn tax_invoice_scale() {
    let t = InvoiceToken {
        shield_scale: "10000".into(),
        classes: vec![t1(1, 80_000)],
        ..token()
    };
    let amount = |a: &str, tax: &str| TaxInvoice {
        amount: Some(a.into()),
        tax_rate_ppm: None,
        tax_amount: Some(tax.into()),
        ..invoice()
    };
    let c = choice();
    let n = "1000000000";
    let ok = amount(n, "80000000");
    assert_eq!(built(&ok, &t, &c), (Some(1), 100_000, 8_000));
    assert_eq!(refused(&amount("70001", "0"), &t, &c), "QrAmountNotScaled");
    assert_eq!(refused(&amount(n, "5601"), &t, &c), "QrAmountNotScaled");
    // beside a rate an unscaled price stays a suggestion
    let rate = TaxInvoice {
        amount: Some("70001".into()),
        ..invoice()
    };
    let offer = invoice_offer(&signed(&rate), &t, NOW).unwrap();
    assert_eq!(
        (offer.price.as_deref(), offer.price_fixed),
        (Some("70001"), false)
    );
    let at = |p: &str| InvoiceChoice {
        price: Some(p.into()),
        ..choice()
    };
    assert_eq!(built(&rate, &t, &at("70000")).1, 7);
    assert_eq!(refused(&rate, &t, &at("70001")), "QrAmountNotScaled");
    assert_eq!(refused(&rate, &t, &c), "QrAmountNotScaled");
}

#[test]
fn tax_invoice_class_match() {
    let (t, c) = (token(), choice());
    let rate = |r| TaxInvoice {
        tax_rate_ppm: Some(r),
        ..invoice()
    };
    let tax = |x: &str| TaxInvoice {
        tax_rate_ppm: None,
        tax_amount: Some(x.into()),
        ..invoice()
    };
    let bare = TaxInvoice {
        tax_rate_ppm: None,
        ..invoice()
    };
    let with = |classes: Vec<TaxClassView>| InvoiceToken { classes, ..token() };
    let range = || class(3, 50_000, 0, 90_000, 0);

    // a rate
    assert_eq!(built(&rate(80_000), &t, &c), (Some(1), 1_000, 80));
    assert_eq!(built(&rate(100_000), &t, &c), (Some(2), 1_000, 100));
    assert_eq!(refused(&rate(90_000), &t, &c), "TAX_NO_MATCHING_CLASS");
    let beside = with(vec![range(), t1(1, 80_000)]);
    assert_eq!(built(&rate(80_000), &beside, &c).0, Some(1));

    // an amount in a range, and above it
    let alone = with(vec![range()]);
    assert_eq!(built(&tax("70"), &alone, &c), (Some(3), 1_000, 70));
    assert_eq!(refused(&tax("95"), &alone, &c), "TAX_NO_MATCHING_CLASS");

    // an amount two classes admit: the person's choice, in the token's order
    let three = with(vec![
        t1(1, 80_000),
        t1(2, 100_000),
        range(),
        TaxClassView {
            retired: true,
            ..t1(4, 80_000)
        },
    ]);
    let offer = invoice_offer(&signed(&tax("80")), &three, NOW).unwrap();
    assert_eq!(
        offer.classes.iter().map(|c| c.id).collect::<Vec<_>>(),
        [1, 3]
    );
    assert!(!offer.untaxed);
    // the retired class it would have matched is told apart, and is no choice
    assert_eq!(
        offer.retired.iter().map(|c| c.id).collect::<Vec<_>>(),
        [4]
    );
    assert_eq!(refused(&tax("80"), &three, &c), "TAX_CLASS_REQUIRED");
    assert_eq!(
        built(&tax("80"), &three, &in_class(1)),
        (Some(1), 1_000, 80)
    );
    assert_eq!(
        built(&tax("80"), &three, &in_class(3)),
        (Some(3), 1_000, 80)
    );
    assert_eq!(
        refused(&tax("80"), &three, &in_class(2)),
        "TAX_NO_MATCHING_CLASS"
    );
    assert_eq!(
        refused(&tax("80"), &three, &in_class(5)),
        "TAX_CLASS_NOT_LIVE"
    );
    assert_eq!(
        refused(&tax("80"), &three, &in_class(4)),
        "TAX_CLASS_NOT_LIVE"
    );
    // an exact rate at its exact tax only
    assert_eq!(refused(&tax("81"), &t, &c), "TAX_NO_MATCHING_CLASS");
    // a stated tax is never paid untaxed
    let untaxed = InvoiceChoice {
        pay: Some(TaxChoice::Untaxed),
        ..choice()
    };
    assert_eq!(refused(&rate(80_000), &t, &untaxed), "TAX_CLASS_REQUIRED");

    let both = TaxInvoice {
        tax_amount: Some("80".into()),
        ..rate(80_000)
    };
    assert_eq!(refused(&both, &t, &c), "QrMalformed");

    // no tax stated: offered, never chosen, with one live class as with two
    for (t, ids) in [
        (with(vec![t1(1, 80_000)]), vec![1]),
        (t.clone(), vec![1, 2]),
    ] {
        let offer = invoice_offer(&signed(&bare), &t, NOW).unwrap();
        assert!(offer.untaxed);
        assert_eq!(offer.classes.iter().map(|c| c.id).collect::<Vec<_>>(), ids);
        assert_eq!(refused(&bare, &t, &c), "TAX_CLASS_REQUIRED");
        assert_eq!(built(&bare, &t, &in_class(1)), (Some(1), 1_000, 80));
        assert_eq!(built(&bare, &t, &untaxed), (None, 1_000, 0));
    }

    // a rate that changed since: the classes in force decide
    let seven = with(vec![t1(1, 70_000)]);
    assert_eq!(refused(&rate(80_000), &seven, &c), "TAX_NO_MATCHING_CLASS");
    assert_eq!(built(&rate(70_000), &seven, &c), (Some(1), 1_000, 70));
}

#[test]
fn tax_invoice_price() {
    let t = token();
    let at = |p: &str| InvoiceChoice {
        price: Some(p.into()),
        ..choice()
    };
    let rate = invoice();
    assert_eq!(built(&rate, &t, &at("900")), (Some(1), 900, 72));
    let open = TaxInvoice {
        amount: None,
        ..invoice()
    };
    assert_eq!(built(&open, &t, &at("500")), (Some(1), 500, 40));
    assert_eq!(refused(&open, &t, &choice()), "Argument");
    let fixed = TaxInvoice {
        tax_rate_ppm: None,
        tax_amount: Some("80".into()),
        ..invoice()
    };
    assert!(invoice_offer(&signed(&fixed), &t, NOW).unwrap().price_fixed);
    assert_eq!(refused(&fixed, &t, &at("900")), "QrAmountNotAllowed");
    assert_eq!(built(&fixed, &t, &at("1000")), (Some(1), 1_000, 80));
    let no_price = TaxInvoice {
        amount: None,
        ..fixed
    };
    assert_eq!(refused(&no_price, &t, &at("1000")), "QrMalformed");
}
