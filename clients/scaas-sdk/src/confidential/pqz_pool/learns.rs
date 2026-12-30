// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! What an `OFFCHAIN` token's verifier learns of an operation whose verdict is asked of it (PQP-0114, "The verifier request's row,
//! class by class"): the review field [`FIELD`], the one place of its words. [`crate::op::Op::build`] adds it to every review that comes
//! with a verdict request and to no other, so the operations with the line are those whose request this SDK makes.
use crate::confidential::words::W;
use crate::op::unhex;
use crate::SdkError;
use serde_json::Value;

pub(crate) const FIELD: &str = "verifier.learns";

/// Of every request.
const COMMON: &str = "The verifier asked, its RPC nodes, whoever ends its TLS connection and every store the request is put on see the \
    whole request (statement, proof, arguments, signature) before the chain does, and keep seeing it if it never lands. They see who \
    asked, by the request's subject and by the network address it came from.";
/// They hold no key: of a token whose requests carry the sealed opening.
const SEALED: &str = "They hold no key and learn no amount or opening the call data does not show.";
/// CTR-PQZ-0037: of a token with its own key and no opening.
const EXPOSED: &str = "They hold no key, but the amounts stay hidden from the verifier only while it has not recovered the holder's key \
    of this token, which a dishonest verifier can do from what the holder publicly does after its answers.";

const DEBIT: &str = "The request names your own UA and holds this payment or withdrawal whole: the verifier learns before it is on the \
    chain that this UA makes it, and learns it also if it is then never sent.";
const STEP_ONE: &str = "The request names your own UA and holds this deposit into the pool by its commitment and sealed delivery: the \
    verifier learns before it is on the chain that this UA makes it, and learns it also if it is then never sent.";
const STEP_TWO: &str = "The request names the depositor, which the deposit's record on the chain names already, with the deposit and its \
    leaf: the verifier learns that step 2 is about to be sent, and from which address.";
const RAGEQUIT: &str = "The request names the depositor and holds the deposit number and the note, which the ragequit publishes when it \
    lands. Before that, and if it never lands, the verifier and those beside it are the only ones that know this exit was begun.";
const BY_RELAYER: &str = "The request names the relayer and never the note's owner. It holds the spend's call data whole (the nullifier, \
    the recipient where the form shows one, the fees), so the verifier can tie that nullifier to that relayer and to the time before it is \
    on the chain. It sees the network address of whoever sends it the request.";
const BY_RECIPIENT: &str =
    "The request is signed by the recipient: it links the recipient to the withdraw before it lands.";
/// PQP-0172: of a request this wallet signs for an operation another party holds.
const HANDED: &str = "Whoever handed you this request sends it to the verifier, from its own network address; this wallet sends nothing.";
const DISCLOSE: &str = "The request carries the disclosed amount in clear to the verifier asked, its RPC nodes and whoever ends its TLS \
    connection, and goes on no store.";

/// The line of the operation `entry`, its struct `message`, whose verdict request is `request`. `sealed`: the token's requests carry
/// the sealed opening; not known is not sealed. `Internal`: an entry PQP-0114 has no sentence for; nothing is asked for one.
pub(crate) fn line(
    entry: &str,
    message: &Value,
    request: &Value,
    sealed: bool,
) -> Result<String, SdkError> {
    let of = match entry {
        "mtxConfidentialTransferSingle"
        | "mtxConfidentialTransferSingleCompact"
        | "mtxConfidentialTransfer"
        | "mtxConfidentialTransferCompact"
        | "mtxConfidentialPayWithTax"
        | "mtxUnshield"
        | "mtxUnshieldUnwrap" => DEBIT,
        "mtxPoolDepositHidden" => STEP_ONE,
        "mtxPoolDepositComplete" => STEP_TWO,
        "mtxPoolRagequit" => RAGEQUIT,
        "mtxPoolWithdraw"
        | "mtxPoolWithdrawStepA"
        | "mtxPoolWithdrawHidden"
        | "mtxPoolWithdrawStepB"
        | "mtxPoolPayWithTax"
        | "mtxPoolLink" => match by_relayer(message, request) {
            true => BY_RELAYER,
            false => BY_RECIPIENT,
        },
        "verifyTransferAmount" => DISCLOSE,
        _ => return Err(SdkError::Internal),
    };
    let amounts = if sealed { SEALED } else { EXPOSED };
    Ok(format!("{COMMON} {amounts} {of}"))
}

/// [`line`] of a request signed for the party that handed it.
pub(crate) fn handed(
    entry: &str,
    message: &Value,
    request: &Value,
    sealed: bool,
) -> Result<String, SdkError> {
    Ok(format!(
        "{} {HANDED}",
        line(entry, message, request, sealed)?
    ))
}

/// Whether the struct's relayer signs the request, and is not also whom the struct pays (VS-0003): anything else is the recipient's.
fn by_relayer(message: &Value, request: &Value) -> bool {
    let id = |v: Option<&Value>| -> Option<W> {
        let b = unhex(v?.as_str()?).ok()?;
        let mut w = [0; 32];
        w.get_mut(32usize.checked_sub(b.len())?..)?
            .copy_from_slice(&b);
        Some(w)
    };
    let subject = id(request.get("subject"));
    subject.is_some_and(|s| s != [0; 32])
        && subject == id(message.get("relayer"))
        && subject != id(message.get("recipient"))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use serde_json::json;

    const RELAYER: &str = "0x2222222222222222222222222222222222222222";

    fn word(a: &str) -> String {
        format!("0x{}{}", "0".repeat(24), &a[2..])
    }

    /// Each class of the table has its own words beside the common ones, and an entry without a sentence no request.
    #[test]
    fn every_class_says_its_own_words() {
        let none = json!({});
        let of = |e: &str| line(e, &none, &none, true).unwrap();
        for (entry, words) in [
            ("mtxConfidentialTransferSingle", DEBIT),
            ("mtxUnshieldUnwrap", DEBIT),
            ("mtxPoolDepositHidden", STEP_ONE),
            ("mtxPoolDepositComplete", STEP_TWO),
            ("mtxPoolRagequit", RAGEQUIT),
            ("verifyTransferAmount", DISCLOSE),
        ] {
            let l = of(entry);
            assert!(l.starts_with(COMMON) && l.ends_with(words), "{entry}");
        }
        for e in ["mtxPoolDepositPublic", ""] {
            assert_eq!(
                line(e, &none, &none, true).unwrap_err().code(),
                "Internal",
                "{e}"
            );
        }
    }

    /// Every entry that can carry a verdict request (VS-0003's map in `ua-rs`) has its sentence: one that joins the map without one is
    /// caught here, before an operation of it is refused.
    #[test]
    fn every_entry_with_a_request_has_a_sentence() {
        let none = json!({});
        let mut n = 0;
        for e in scaas_ua::facade::pqz_pool::pqz_request_entries() {
            assert!(line(e, &none, &none, false).is_ok(), "{e}: no sentence");
            n += 1;
        }
        assert!(n > 15, "the control: {n} entries");
    }

    /// A relayer's request never holds the recipient's line and the reverse; a signer not told apart is the recipient.
    #[test]
    fn a_relayers_request_is_not_the_recipients() {
        let payee = format!("0x{}", "33".repeat(32));
        let m = json!({"relayer": RELAYER, "recipient": payee});
        let of =
            |m: &Value, s: Value| line("mtxPoolWithdraw", m, &json!({"subject": s}), true).unwrap();
        let by = of(&m, json!(word(RELAYER)));
        assert!(by.contains(BY_RELAYER) && !by.contains(BY_RECIPIENT));
        let own = json!({"relayer": RELAYER, "recipient": word(RELAYER)});
        let zero = json!({"relayer": format!("0x{}", "0".repeat(40)), "recipient": payee});
        for l in [
            of(&m, json!(payee)),
            of(&m, Value::Null),
            of(&own, json!(word(RELAYER))),
            of(&zero, json!(word(&format!("0x{}", "0".repeat(40))))),
        ] {
            assert!(l.contains(BY_RECIPIENT) && !l.contains(BY_RELAYER));
        }
    }

    /// The amounts are said hidden without a condition only where the token's requests carry the opening.
    #[test]
    fn an_exposed_key_is_said() {
        let none = json!({});
        let l = |sealed| line("mtxUnshield", &none, &none, sealed).unwrap();
        assert!(l(true).contains(SEALED) && !l(true).contains(EXPOSED));
        assert!(l(false).contains(EXPOSED) && !l(false).contains(SEALED));
    }
}
