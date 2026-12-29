// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! zether-tax Z19: a Zether key signs its own invoice through a checked call (CLI-QR-0002, ZTX-0003). The digest's known answer is a
//! literal EIP-712 encoder's. UNAUDITED.
#[path = "support/ztax.rs"]
mod ztax;
use scaas_ua::facade::pay_request::*;
use scaas_ua::facade::zether::vectors_key_uses;
use scaas_ua::keccak256;
use scaas_ua::wallet::Error;
use ztax::*;

fn invoice(to: Word) -> TaxInvoice {
    TaxInvoice {
        chain_uid: [0x24; 32],
        chain_id: 31337,
        token: [0xAB; 20],
        to,
        amount: Some(1_000_000),
        tax: InvoiceTax::Rate(80_000),
        reference: Some(([0x5A; 32], [0x9A; 32])),
        valid_until: Some(1_900_000_000),
        payer: Some([0x33; 32]),
    }
}

fn n(x: u128) -> Word {
    let mut w = [0; 32];
    w[16..].copy_from_slice(&x.to_be_bytes());
    w
}
/// The QR spec's §3.2, its type string written out.
fn literal(i: &TaxInvoice) -> Word {
    const POOL: &str = "PoolRequest(uint8 family,uint64 kemVersion,bytes32 kemPkHash,bytes kemPk,uint32 k,bytes aK,RequestBundle bundle)";
    const BUNDLE: &str = "RequestBundle(uint8 scope,uint64 version,bytes pqzKey,bytes32 pqzKeyHash,bytes openKem,bytes32 openKemHash)";
    let ty = [
        "PaymentRequest(bytes32 chainUid,string token,bytes32 to,string payment,bool hasAmount,uint256 amount,bytes32 salt,bytes32 payNo,bool save,uint16 schema,bytes body,uint256 validUntil,bool hasTaxRate,uint32 taxRatePpm,bool hasTaxAmount,uint256 taxAmount,bytes32 payer,string relayer,PoolRequest pool,string tokenPolicy,TokenAmount[] tokens)",
        POOL,
        BUNDLE,
        "TokenAmount(string token,uint256 amount)",
    ]
    .concat();
    let (z, none) = ([0u8; 32], keccak256(b""));
    let bundle = [keccak256(BUNDLE.as_bytes()), z, z, none, z, none, z].concat();
    let pool = [
        keccak256([POOL, BUNDLE].concat().as_bytes()),
        z,
        z,
        z,
        none,
        z,
        none,
        keccak256(&bundle),
    ]
    .concat();
    let flag = |b: bool| n(b.into());
    let (rate, tax) = match i.tax {
        InvoiceTax::Rate(r) => (Some(r), None),
        InvoiceTax::Amount(t) => (None, Some(t)),
        InvoiceTax::Nothing => (None, None),
    };
    let (salt, pay_no) = i.reference.unwrap_or_default();
    let message = [
        keccak256(ty.as_bytes()),
        i.chain_uid,
        keccak256(format!("0x{}", hex::encode(i.token)).as_bytes()),
        i.to,
        keccak256(b"amount-hidden"),
        flag(i.amount.is_some()),
        n(i.amount.unwrap_or(0)),
        salt,
        pay_no,
        z,
        z,
        none,
        n(i.valid_until.unwrap_or(0).into()),
        flag(rate.is_some()),
        n(rate.unwrap_or(0).into()),
        flag(tax.is_some()),
        n(tax.unwrap_or(0)),
        i.payer.unwrap_or_default(),
        none,
        keccak256(&pool),
        none,
        none,
    ]
    .concat();
    let domain = [
        keccak256(b"EIP712Domain(string name,string version,uint256 chainId,bytes32 salt)"),
        keccak256(b"SCaaS payment request"),
        keccak256(b"1"),
        n(i.chain_id.into()),
        i.chain_uid,
    ]
    .concat();
    keccak256(&[&[0x19, 1][..], &keccak256(&domain), &keccak256(&message)].concat())
}

/// Every field alone changed: the signature is over all of them.
fn changes(i: &TaxInvoice) -> Vec<(&'static str, TaxInvoice)> {
    let mut out = Vec::new();
    let mut add = |what, f: &dyn Fn(&mut TaxInvoice)| {
        let mut x = i.clone();
        f(&mut x);
        out.push((what, x));
    };
    add("chain_uid", &|x| x.chain_uid[0] ^= 1);
    add("chain_id", &|x| x.chain_id += 1);
    add("token", &|x| x.token[0] ^= 1);
    add("amount", &|x| x.amount = Some(1));
    add("no amount", &|x| x.amount = None);
    add("rate", &|x| x.tax = InvoiceTax::Rate(80_001));
    add("rate 0", &|x| x.tax = InvoiceTax::Rate(0));
    add("tax amount", &|x| x.tax = InvoiceTax::Amount(80_000));
    add("no tax field", &|x| x.tax = InvoiceTax::Nothing);
    add("salt", &|x| x.reference = Some(([0x5B; 32], [0x9A; 32])));
    add("pay_no", &|x| x.reference = Some(([0x5A; 32], [0x9B; 32])));
    add("no reference", &|x| x.reference = None);
    add("valid_until", &|x| x.valid_until = None);
    add("payer", &|x| x.payer = None);
    out
}

#[test]
fn ztax_invoice_signature_wallet_only() {
    let w = wallet();
    let (bob, dave) = (key(&w, "bob"), key(&w, "dave"));
    let i = invoice(bob.ua());
    assert_eq!(i.digest(), Ok(literal(&i)));
    assert_eq!(
        format!("{i:?}"),
        "TaxInvoice",
        "a log line holds no price and no payNo"
    );
    let sig = bob.sign_pay_request(&i, &i).unwrap();
    assert_eq!(i.verify(KIND, &bob.y(), &sig), Ok(()));
    let invalid = Err(InvoiceRefusal::SignatureInvalid);
    assert_eq!(
        InvoiceRefusal::SignatureInvalid.name(),
        "QrSignatureInvalid"
    );
    let before = vectors_key_uses();
    for (what, x) in changes(&i) {
        assert_eq!(x.digest(), Ok(literal(&x)), "{what}");
        assert_eq!(x.verify(KIND, &bob.y(), &sig), invalid, "{what}");
        for (request, shown) in [(&x, &i), (&i, &x)] {
            let r = bob.sign_pay_request(request, shown);
            assert_eq!(r, Err(Error::Argument), "{what}: not what was shown");
        }
    }
    // another payee: neither key signs the other's, nor passes for it
    let r = dave.sign_pay_request(&i, &i);
    assert_eq!(r, Err(Error::Argument), "`to` is not this key's");
    assert_eq!(
        vectors_key_uses(),
        before,
        "a refusal leaves the key unused"
    );
    let mut other = i.clone();
    other.to = dave.ua();
    let theirs = dave.sign_pay_request(&other, &other).unwrap();
    assert_eq!(i.verify(KIND, &dave.y(), &theirs), invalid);
    assert_eq!(i.verify(KIND, &bob.y(), &theirs), invalid);
    let mut flipped = sig.clone();
    flipped[70] ^= 1;
    assert_eq!(i.verify(KIND, &bob.y(), &flipped), invalid);
    assert_eq!(i.verify(KIND, &bob.y(), &[]), invalid);

    // under its own purpose, which is in no list a generic route takes
    let tag = keccak256(b"scaas.ua.purpose.pay-request.v1");
    let ok = |purpose: &Word| {
        let m = scaas_ua::ua_message(KIND, purpose, &literal(&i)).unwrap();
        scaas_ua::verify::verify(KIND, &bob.y(), &m, &sig, false, true)
    };
    assert!(ok(&tag) && !ok(&scaas_ua::purpose_tag("zether-auth").unwrap()));
    assert!(scaas_ua::purpose_tag("pay-request").is_err());
    #[cfg(feature = "app-core")]
    assert!(scaas_ua::wallet::is_scaas_purpose(&tag));

    type Edit = fn(&mut TaxInvoice);
    let bad: [(&str, Edit); 8] = [
        ("a zero payer", |x| x.payer = Some([0; 32])),
        ("a zero salt", |x| x.reference = Some(([0; 32], [1; 32]))),
        ("valid_until 0", |x| x.valid_until = Some(0)),
        ("over 100 %", |x| x.tax = InvoiceTax::Rate(1_000_001)),
        ("a tax amount without a price", |x| {
            (x.amount, x.tax) = (None, InvoiceTax::Amount(1))
        }),
        ("no token", |x| x.token = [0; 20]),
        ("no chain", |x| x.chain_uid = [0; 32]),
        ("no payee", |x| x.to = [0; 32]),
    ];
    for (what, f) in bad {
        let mut x = i.clone();
        f(&mut x);
        assert_eq!(x.digest(), Err(InvoiceRefusal::Malformed), "{what}");
        let r = bob.sign_pay_request(&x, &x);
        assert_eq!(r, Err(Error::Argument), "{what}");
    }
}
