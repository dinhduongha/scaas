// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! What the subject of a request signed (VS-0003), rebuilt from the request alone: the token's own `PqzAuth` of a debit
//! (`PqzCore.authDigest`), `PqzTaxAuth` of a taxed payment (`PqzTaxLib.authDigest`), each with the second auditor's words in a struct of
//! its own where the payment names one (SAU-0031), `PqzPoolRagequitAuth` of a ragequit, else
//! `PqzVerifyRequest`, each in the token's EIP-712 domain and under its own purpose. Pure, of any body: a short statement is read as if zeros followed. UNAUDITED.

use alloy::primitives::{keccak256, Address, B256, U256};
use alloy::sol_types::{Eip712Domain, SolStruct};

use crate::abi::PqzPoolRagequitAuth;
use crate::lean::Request;
use crate::{NamedAuditor, Plan, Pool, Refusal};

/// `PqzAuth`'s and `PqzTaxAuth`'s common fields, `op` to `memoHash`: the op byte and the header's words.
macro_rules! header {
    () => {
        "uint8 op,bytes32 opTag,bytes32 psid,uint256 chainId,address token,address registry,bytes32 from,bytes32 to,\
         bytes32 beneficiary,uint256 fee,uint256 amount,bytes32 recipient,uint64 sendCounter,uint64 p,uint256 validUntilBlock,\
         bool auditorOn,uint256 shieldIn,bytes32 chainUid,bytes32 binding,uint128 salt,bytes32 memoHash,"
    };
}
macro_rules! tail {
    () => {
        "bytes32 bodyHash,bytes32 proofHash,bytes32 auditorUA,uint64 auditorKeyVersion,uint8 auditorCheck"
    };
}
macro_rules! block {
    () => {
        "bytes32 payee,bytes32 taxAccount,bytes32 feePayee,uint32 taxRateLo,uint64 taxFloor,uint32 taxRateHi,uint64 taxCap,\
         uint64 minAmt,uint32 feeRateLo,uint64 feeFloor,bytes32 payId,bytes32 envHash,uint8 taxClass,"
    };
}
const PQZ_AUTH: &str = concat!("PqzAuth(", header!(), tail!(), ")");
const PQZ_TAX_AUTH: &str = concat!("PqzTaxAuth(", header!(), block!(), tail!(), ")");
const PQZ_SECOND_AUTH: &str = concat!(
    "PqzSecondAuditorAuth(",
    header!(),
    tail!(),
    ",bytes32 secondAuditorUA,uint64 secondAuditorKeyVersion,bytes32 payId,uint8 recordMode)"
);
const PQZ_TAX_SECOND_AUTH: &str = concat!(
    "PqzTaxSecondAuditorAuth(",
    header!(),
    block!(),
    tail!(),
    ",bytes32 secondAuditorUA,uint64 secondAuditorKeyVersion)"
);
/// The statement's header, and with a taxed payment's rule block.
pub(crate) const HEADER: usize = 640;
const TAX_HEADER: usize = 1_024;

alloy::sol! {
    #[derive(Debug)]
    struct PqzVerifyRequest {
        bytes32 requestId; bytes32 statementHash; bytes32 proofHash; bytes32 verifier; bytes32 subject;
        uint32 pqzVerifierEpoch; uint64 verdictValidUntil; uint64 expiresAt;
    }
}

/// The PQZ token's EIP-712 domain: `"SCaaS PqzToken"`, `"1"`, the chain id, the token, salt `chainUid`.
pub fn token_domain(chain_id: U256, token: Address, chain_uid: B256) -> Eip712Domain {
    Eip712Domain::new(
        Some("SCaaS PqzToken".into()),
        Some("1".into()),
        Some(chain_id),
        Some(token),
        Some(chain_uid),
    )
}

fn number(x: u64) -> B256 {
    U256::from(x).into()
}

/// The three words of the auditor a payment names; zero for a debit that names none.
fn auditor_words(n: Option<NamedAuditor>) -> [B256; 3] {
    n.map_or([B256::ZERO; 3], |n| {
        [n.ua, number(n.key_version), number(n.check.into())]
    })
}

/// The typed data over the op byte, the statement's first words as they stand, `class` (a taxed payment's), the hash of the
/// statement's rest, the proof's hash and the words of the auditors named.
fn debit_digest(
    typehash: B256,
    op: u8,
    head: &[u8],
    class: Option<u8>,
    hashes: [B256; 2],
    auditors: &[B256],
    domain: &Eip712Domain,
) -> B256 {
    let byte = |x: u8| B256::with_last_byte(x);
    let mut b = [typehash, byte(op)].concat();
    b.extend(head);
    b.extend(class.iter().flat_map(|c| byte(*c)));
    b.extend([&hashes[..], auditors].concat().iter().flatten());
    signing_hash(domain, keccak256(b))
}

fn signing_hash(domain: &Eip712Domain, hash_struct: B256) -> B256 {
    keccak256([&[0x19, 1], &domain.separator()[..], &hash_struct[..]].concat())
}

/// The first `n` bytes of a statement and the hash of what follows them.
fn cut(statement: &[u8], n: usize) -> (Vec<u8>, B256) {
    let at = n.min(statement.len());
    let mut head = statement[..at].to_vec();
    head.resize(n, 0);
    (head, keccak256(&statement[at..]))
}

impl Request {
    /// The purpose and the digest the subject's one signature is over; the entry names which.
    pub fn signed_digest(&self, chain_uid: B256) -> Result<(B256, B256), Refusal> {
        let domain = token_domain(self.chain_id, self.token, chain_uid);
        let (st, plan) = (&self.statement, &self.op.plan);
        let proof = keccak256(&self.proof);
        let mut auditors = auditor_words(plan.named()).to_vec();
        // the struct of a debit, how much of the statement it spells, its class
        let (fields, head, class) = match plan {
            Plan::Tax(t, _) => (PQZ_TAX_AUTH, TAX_HEADER, Some(t.taxClass)),
            Plan::TaxSecond(x) => {
                let (t, a) = &**x;
                auditors.extend([a.secondAuditorUA, number(a.secondAuditorKeyVersion)]);
                (PQZ_TAX_SECOND_AUTH, TAX_HEADER, Some(t.taxClass))
            }
            Plan::TransferSecond(_, a) => {
                auditors.extend([a.secondAuditorUA, number(a.secondAuditorKeyVersion)]);
                auditors.extend([a.payId, number(a.recordMode.into())]);
                (PQZ_SECOND_AUTH, HEADER, None)
            }
            _ => (PQZ_AUTH, HEADER, None),
        };
        Ok(match plan {
            p if p.debit() => {
                let (head, body) = cut(st, head);
                let th = keccak256(fields);
                let d = debit_digest(th, p.op(), &head, class, [body, proof], &auditors, &domain);
                let purpose = if class.is_some() {
                    "scaas.ua.purpose.pqz-tax-auth.v1"
                } else {
                    "scaas.ua.purpose.zether-auth.v1"
                };
                (keccak256(purpose), d)
            }
            // `poolAuth`, over the pool's own struct, as the token checks it at the landing
            Plan::Pool(Pool::Ragequit((r, _))) => {
                let r = PqzPoolRagequitAuth {
                    op: r.clone(),
                    proofHash: proof,
                };
                let purpose = keccak256("scaas.ua.purpose.pqz-pool.v1");
                (purpose, r.eip712_signing_hash(&domain))
            }
            _ => {
                let r = PqzVerifyRequest {
                    requestId: self.id,
                    statementHash: keccak256(st),
                    proofHash: proof,
                    verifier: self.verifier,
                    subject: self.subject,
                    pqzVerifierEpoch: self.pqz_verifier_epoch,
                    verdictValidUntil: self.verdict_valid_until,
                    expiresAt: self.expires_at,
                };
                let purpose = keccak256("scaas.ua.purpose.pqz-verify-request.v1");
                (purpose, r.eip712_signing_hash(&domain))
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lean::{read, Encoding, SIG_MAX_LEAST};
    use serde_json::{json, Value};

    fn file(f: &str) -> Value {
        let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/../smartcontracts/vectors/");
        serde_json::from_slice(&std::fs::read(format!("{dir}{f}")).unwrap()).unwrap()
    }
    fn word(v: &Value) -> B256 {
        v.as_str().unwrap().parse().unwrap()
    }
    fn request(v: &Value) -> Request {
        read(v.to_string().as_bytes(), Encoding::Json, SIG_MAX_LEAST).unwrap()
    }
    /// clientkeys' payment of `op`.
    fn payment(op: u8) -> Value {
        let f = file("pqz/verify_request.json");
        let mut l = f["payments"].as_array().unwrap().iter();
        l.find(|r| r["op"] == op).unwrap()["request"].clone()
    }

    #[test]
    fn typehashes_are_pinned() {
        for (what, got, want) in [
            // `PqzCore.AUTH_TYPEHASH`, `PqzTaxLib.TAX_AUTH_TYPEHASH`
            (
                "PqzAuth",
                keccak256(PQZ_AUTH),
                "0x1fcc75efebfe55c861caf64bb7a13d0e18d461ed8092332cfd4aa6f69c661458",
            ),
            (
                "PqzTaxAuth",
                keccak256(PQZ_TAX_AUTH),
                "0x9f10be21d01606aea342a2980812596bdc608471da442c10fe8293b594686a75",
            ),
            // `PqzSecondAuditorLib`'s and `PqzSecondAuditorTaxLib`'s, by clientkeys' rows
            (
                "PqzSecondAuditorAuth",
                keccak256(PQZ_SECOND_AUTH),
                "0x426e778cbb7dde1063cc08a2172a5e3ee65dc449079e2e46bb880f06ef985ada",
            ),
            (
                "PqzTaxSecondAuditorAuth",
                keccak256(PQZ_TAX_SECOND_AUTH),
                "0x16c428b0028bec99a913e787e6f518a509e09d570776a373775993f606066b81",
            ),
        ] {
            assert_eq!(got.to_string(), want, "{what}");
        }
    }

    #[test]
    fn verify_request_typehash_is_pinned() {
        assert_eq!(
            keccak256(&*PqzVerifyRequest::eip712_encode_type()).to_string(),
            "0xb15e2916d03c0e8b4bba711fee6ecbaa15e752ef948d7b60ffac48d02b98ae91"
        );
    }

    /// A debit of the statement vector `form` as a request, the auditor its description names, and its row.
    fn statement_row(form: &str, entry: &str) -> (Value, Value) {
        let f = file(&format!("pqz/n2304-kmax4096/statement_{form}.json"));
        let row = f["rows"][0].clone();
        let mut q = match entry {
            "mtxUnshield" => {
                let f = file("pqz-pool/n2304-kmax4096/typed-signer.json");
                let mut l = f["verifyWire"].as_array().unwrap().iter();
                l.find(|r| r["name"] == entry).unwrap()["request"].clone()
            }
            _ => {
                let mut q = payment(row["op"].as_u64().unwrap() as u8);
                let ua = keccak256("pqz-vectors: PqzAuth.auditorUA");
                q["op"]["auditorUA"] = json!(ua);
                q["op"]["auditorKeyVersion"] = "7".into();
                q["op"]["auditorCheck"] = 2.into();
                q
            }
        };
        let hex = |v: &Value| json!(format!("0x{}", v.as_str().unwrap()));
        q["op"]["entry"] = entry.into();
        q["chainId"] = row["header"]["chainId"].clone();
        q["token"] = hex(&row["header"]["token"]);
        q["statement"] = hex(&row["stmt"]);
        q["proof"] = hex(&row["auth_proof"]);
        (q, row)
    }
    fn uid() -> B256 {
        B256::repeat_byte(0xc1)
    }
    const DEBITS: [(&str, &str); 3] = [
        ("transfer", "mtxConfidentialTransferSingle"),
        ("burn", "mtxUnshield"),
        ("transfer_multi", "mtxConfidentialTransfer"),
    ];

    #[test]
    fn pqz_auth_digest_equals_the_statement_vectors() {
        for (form, entry) in DEBITS {
            let (q, row) = statement_row(form, entry);
            let (purpose, digest) = request(&q).signed_digest(uid()).unwrap();
            assert_eq!(purpose, keccak256("scaas.ua.purpose.zether-auth.v1"));
            let want = format!("0x{}", row["auth_digest"]["pqzl"].as_str().unwrap());
            assert_eq!(digest.to_string(), want, "{form}");
        }
    }

    #[test]
    fn pqz_auth_digest_moves_with_each_auditor_word() {
        for (form, entry) in [DEBITS[0], DEBITS[2]] {
            let (q, _) = statement_row(form, entry);
            let of = |q: &Value| request(q).signed_digest(uid()).unwrap().1;
            for (k, v) in [
                ("auditorUA", json!(uid())),
                ("auditorKeyVersion", json!("8")),
                ("auditorCheck", json!(1)),
            ] {
                let mut x = q.clone();
                x["op"][k] = v;
                assert_ne!(of(&x), of(&q), "{form}: {k}");
            }
        }
    }

    /// The op byte is the entry's, which the statement does not say: one statement signed as op 7 is no signature of op 1.
    #[test]
    fn single_transfer_auth_over_op_byte_7_is_another_digest() {
        let (single, row) = statement_row("transfer", DEBITS[0].1);
        let mut multi = payment(7);
        for k in ["chainId", "token", "statement", "proof"] {
            multi[k] = single[k].clone();
        }
        for k in ["auditorUA", "auditorKeyVersion", "auditorCheck"] {
            multi["op"][k] = single["op"][k].clone();
        }
        let d = [&single, &multi].map(|q| request(q).signed_digest(uid()).unwrap().1);
        let want = format!("0x{}", row["auth_digest"]["pqzl"].as_str().unwrap());
        assert_eq!(d[0].to_string(), want);
        assert_ne!(d[1], d[0]);
    }

    /// The `n` words of the struct `name` in the row's message that a statement's header spells, which follow the op byte.
    fn header_of(row: &Value, name: &str, n: usize) -> Vec<u8> {
        let types = row["types"][name].as_array().unwrap();
        let words = types[1..=n].iter().map(|t| {
            let v = &row["message"][t["name"].as_str().unwrap()];
            let n = match v {
                Value::Bool(b) => U256::from(*b as u8),
                Value::Number(n) => U256::from(n.as_u64().unwrap()),
                v => v.as_str().unwrap().parse().unwrap(),
            };
            n.to_be_bytes::<32>()
        });
        words.collect::<Vec<_>>().concat()
    }

    /// The row's message as a request: its 32 words, then a body and a proof of our own, whose hashes the row does not have.
    fn tax_request() -> (Value, Value) {
        let f = file("typed/typed_ops.json");
        let row = f["ops"]["PqzTaxAuth"].clone();
        let m = &row["message"];
        let head = header_of(&row, "PqzTaxAuth", 32);
        assert_eq!(head.len(), TAX_HEADER);
        let mut q = payment(16);
        let text = |k: &str| m[k].as_str().unwrap().to_owned();
        q["chainId"] = text("chainId").parse::<u64>().unwrap().into();
        q["token"] = m["token"].clone();
        q["statement"] = json!(alloy::hex::encode_prefixed([&head[..], b"body"].concat()));
        q["proof"] = json!(alloy::hex::encode_prefixed(b"proof"));
        q["op"]["args"]["taxClass"] = m["taxClass"].clone();
        for k in ["auditorUA", "auditorKeyVersion", "auditorCheck"] {
            q["op"][k] = m[k].clone();
        }
        (q, row)
    }

    #[test]
    fn tax_auth_digest_equals_typed_ops_row() {
        let (q, row) = tax_request();
        let (q, d, m) = (request(&q), &row["domains"]["pqz"], &row["message"]);
        let salt = word(&d["domain"]["salt"]);
        let domain = token_domain(q.chain_id, q.token, salt);
        assert_eq!(json!(domain.separator()), d["domainSeparator"]);
        let Plan::Tax(t, n) = &q.op.plan else {
            panic!("not a taxed payment")
        };
        let (head, class) = (&q.statement[..TAX_HEADER], Some(t.taxClass));
        let (th, words) = (keccak256(PQZ_TAX_AUTH), auditor_words(Some(*n)));
        let hashes = ["bodyHash", "proofHash"].map(|k| word(&m[k]));
        // the row's two hashes are fillers with no preimage: the words as this file orders them, then the hashes a request gives
        let of = |h| debit_digest(th, 16, head, class, h, &words, &domain);
        assert_eq!(json!(of(hashes)), d["digest"]);
        let (purpose, digest) = q.signed_digest(salt).unwrap();
        assert_eq!(json!(purpose), d["msig"]["purposeTag"]);
        assert_eq!(digest, of([keccak256("body"), keccak256("proof")]));
    }

    /// SAU-0031: the signed structs of ops 18 and 19 by clientkeys' rows, whose body and proof hashes are fillers with no preimage: the
    /// words as the request gives them under the row's hashes are the row's digest, and under its own are what the subject signs. The
    /// structs bind no relayer and no fee recipient, and the request has neither.
    #[test]
    fn second_auditor_auth_digests_equal_typed_ops_rows() {
        let rows = file("typed/typed_ops_second_auditor_pqz.json")["ops"].take();
        let wire = file("pqz/verdict_wire.json")["lean"]["requests"].take();
        for (name, entry, op, words) in [
            (
                "PqzSecondAuditorAuth",
                "mtxConfidentialTransferSecondAuditor",
                18,
                20,
            ),
            (
                "PqzTaxSecondAuditorAuth",
                "mtxConfidentialPayWithTaxSecondAuditor",
                19,
                32,
            ),
        ] {
            let (row, m) = (&rows[name], &rows[name]["message"]);
            assert_eq!(m["op"], op);
            let mut wire = wire.as_array().unwrap().iter();
            let mut q = wire.find(|r| r["name"] == entry).unwrap()["body"].clone();
            q["chainId"] = m["chainId"]
                .as_str()
                .unwrap()
                .parse::<u64>()
                .unwrap()
                .into();
            q["token"] = m["token"].clone();
            let head = header_of(row, name, words);
            q["statement"] = json!(alloy::hex::encode_prefixed([&head[..], b"body"].concat()));
            q["proof"] = json!(alloy::hex::encode_prefixed(b"proof"));
            let args = &mut q["op"]["args"];
            let class = (op == 19).then(|| m["taxClass"].as_u64().unwrap() as u8);
            if let Some(c) = class {
                args["t"]["taxClass"] = c.into();
            }
            let signed = [
                "auditorUA",
                "auditorKeyVersion",
                "auditorCheck",
                "secondAuditorUA",
                "secondAuditorKeyVersion",
            ];
            let signed = signed
                .into_iter()
                .chain(["payId", "recordMode"].into_iter().filter(|_| op == 18));
            let mut auditors = Vec::new();
            for k in signed {
                args["a"][k] = m[k].clone();
                let n = m[k].as_u64().map(U256::from);
                auditors.push(B256::from(
                    n.unwrap_or_else(|| m[k].as_str().unwrap().parse().unwrap()),
                ));
            }
            let (d, th) = (&row["domains"]["pqz"], word(&row["typehash"]));
            let salt = word(&d["domain"]["salt"]);
            let q = request(&q);
            let domain = token_domain(q.chain_id, q.token, salt);
            assert_eq!(json!(domain.separator()), d["domainSeparator"]);
            let of = |h| debit_digest(th, op, &head, class, h, &auditors, &domain);
            let hashes = ["bodyHash", "proofHash"].map(|k| word(&m[k]));
            assert_eq!(json!(of(hashes)), d["digest"], "{entry}");
            let own = q.signed_digest(salt).unwrap().1;
            assert_eq!(own, of([keccak256("body"), keccak256("proof")]), "{entry}");
        }
    }

    #[test]
    fn tax_auth_as_pqz_auth_is_another_digest() {
        let (q, _) = tax_request();
        let mut plain = payment(1);
        for k in ["chainId", "token", "statement", "proof"] {
            plain[k] = q[k].clone();
        }
        let (a, b) = (
            request(&q).signed_digest(uid()).unwrap(),
            request(&plain).signed_digest(uid()).unwrap(),
        );
        assert_ne!(a.0, b.0, "the purpose");
        assert_ne!(a.1, b.1);
    }

    #[test]
    fn tax_auth_digest_moves_with_a_block_word_and_with_tax_class() {
        let (q, _) = tax_request();
        let of = |q: &Value| request(q).signed_digest(uid()).unwrap().1;
        // each word of the rule block, by one digit of the statement's text
        for w in 20..32 {
            let mut x = q.clone();
            let mut s = q["statement"].as_str().unwrap().to_owned();
            let at = 2 + 64 * (w + 1) - 1;
            let other = if &s[at..=at] == "0" { "1" } else { "0" };
            s.replace_range(at..=at, other);
            x["statement"] = s.into();
            assert_ne!(of(&x), of(&q), "word {w}");
        }
        let mut x = q.clone();
        let class = x["op"]["args"]["taxClass"].as_u64().unwrap();
        x["op"]["args"]["taxClass"] = (class ^ 1).into();
        assert_ne!(of(&x), of(&q));
    }

    /// clientkeys' digests of the nine requests a `requestSig` signs, the relayer's withdraw and the disclosures among them.
    #[test]
    fn request_digest_equals_l3s_rows() {
        let f = file("pqz-pool/n2304-kmax4096/typed-signer.json");
        let rows = f["verifyRequests"].as_array().unwrap();
        for r in rows {
            let mut q = r["request"].clone();
            q["requestSig"] = json!({"keyData": "0x", "signature": "0x01", "members": []});
            let (purpose, digest) = request(&q)
                .signed_digest(word(&r["domain"]["chainUid"]))
                .unwrap();
            assert_eq!(json!(purpose), r["purposeTag"], "{}", r["name"]);
            assert_eq!(json!(digest), r["digest"], "{}", r["name"]);
        }
        assert_eq!(rows.len(), 9);
    }

    #[test]
    fn typehash_equals_l3s_row() {
        let f = file("pqz-pool/n2304-kmax4096/typed-signer.json");
        let rows = f["verifyType"].as_array().unwrap();
        assert_eq!(rows.len(), 1);
        let ty = PqzVerifyRequest::eip712_encode_type();
        assert_eq!(json!(ty), rows[0]["typeString"]);
        assert_eq!(json!(keccak256(&*ty)), rows[0]["typehash"]);
    }

    /// Per class and subject, the service's own decode gives the row's id and the row's struct hash gives the digest above.
    #[test]
    fn l3_verify_request_rows() {
        let f = file("pqz-pool/n2304-kmax4096/typed-signer.json");
        let rows = f["verifyRequests"].as_array().unwrap();
        let mut classes = std::collections::BTreeMap::new();
        for r in rows {
            let mut q = r["request"].clone();
            q["requestSig"] = json!({"keyData": "0x", "signature": "0x01", "members": []});
            let (x, d) = (request(&q), &r["domain"]);
            assert_eq!(json!(x.id), r["requestId"], "{}", r["name"]);
            let domain = token_domain(x.chain_id, x.token, word(&d["chainUid"]));
            let of = signing_hash(&domain, word(&r["hashStruct"]));
            assert_eq!(x.signed_digest(word(&d["chainUid"])).unwrap().1, of);
            *classes.entry(r["class"].as_str().unwrap()).or_insert(0) += 1;
        }
        let want = [("disclose", 2), ("poolNoteIn", 1), ("poolNoteOut", 6)];
        assert_eq!(classes, want.into());
    }

    /// Each field of the first row but its signature moves the id, to clientkeys' value.
    #[test]
    fn l3_verify_id_rows() {
        let f = file("pqz-pool/n2304-kmax4096/typed-signer.json");
        let first = &f["verifyRequests"][0];
        let rows = f["verifyIds"].as_array().unwrap();
        for r in rows {
            assert_eq!(r["of"], first["name"]);
            let mut q = first["request"].clone();
            q["requestSig"] = json!({"keyData": "0x", "signature": "0x01", "members": []});
            let field = r["field"].as_str().unwrap();
            q[field] = r["value"].clone();
            let id = json!(request(&q).id);
            assert_eq!(id, r["requestId"], "{field}");
            let moved = id != first["requestId"];
            assert_eq!(moved, field != "requestSig", "{field}");
        }
        assert_eq!(rows.len(), 11);
    }

    /// A request names neither its id nor its class: a body that claims either is refused, right or wrong, and the id the service
    /// derives tells the row's own from the other.
    #[test]
    fn l3_refusal_rows_refused() {
        let f = file("pqz-pool/n2304-kmax4096/typed-signer.json");
        let first = &f["verifyRequests"][0];
        let mut q = first["request"].clone();
        q["requestSig"] = json!({"keyData": "0x", "signature": "0x01", "members": []});
        let id = json!(request(&q).id);
        let rows = f["verifyRefusals"].as_array().unwrap();
        for r in rows {
            assert_eq!(r["of"], first["name"]);
            for field in ["requestId", "class"] {
                let mut q = q.clone();
                q[field] = r[field].clone();
                let e = read(q.to_string().as_bytes(), Encoding::Json, SIG_MAX_LEAST);
                assert_eq!(e.err().map(|e| e.error), Some("BAD_REQUEST"), "{field}");
            }
            let own = r["requestId"] == id && r["class"] == first["class"];
            assert_eq!(own, r["accept"] == true, "{}", r["name"]);
        }
        assert_eq!(rows.len(), 3);
    }

    /// A ragequit signs the pool's struct and the proof's hash, never a request's digest: one signature cannot stand for the other.
    #[test]
    fn ragequit_auth_digest_equals_l3s_row() {
        let typed = file("pqz-pool/n2304-kmax4096/typed.json");
        let mut l = typed["typehashes"].as_array().unwrap().iter();
        let row = l.find(|r| r["name"] == "PqzPoolRagequitAuth").unwrap();
        let ty = PqzPoolRagequitAuth::eip712_encode_type();
        assert_eq!(json!(keccak256(&*ty)), row["typehash"]);

        let auth = file("pqz-pool/n2304-kmax4096/auth.json");
        let row = &auth["signed"][0];
        let f = file("pqz-pool/n2304-kmax4096/typed-signer.json");
        let mut l = f["verifyWire"].as_array().unwrap().iter();
        let wire = l.find(|r| r["name"] == "mtxPoolRagequit").unwrap();
        let mut q = wire["request"].clone();
        q["poolAuth"] = json!({"keyData": "0x", "signature": "0x01", "members": []});
        let mut r = request(&q);
        let (d, v) = (&row["domain"], &row["value"]["op"]);
        r.chain_id = d["chainId"].as_str().unwrap().parse().unwrap();
        r.token = d["contract"].as_str().unwrap().parse().unwrap();
        let Plan::Pool(Pool::Ragequit((x, _))) = &mut r.op.plan else {
            panic!("a ragequit")
        };
        let mut v = v.clone();
        for n in ["depositNo", "keyVersion", "validUntilBlock"] {
            v[n] = v[n].to_string().into();
        }
        for w in ["w0", "w1"] {
            let n: U256 = v["nullifier"][w].as_str().unwrap().parse().unwrap();
            v["nullifier"][w] = n.to_string().into();
        }
        *x = serde_json::from_value(v).unwrap();
        let of = |r: &Request| r.signed_digest(word(&d["chainUid"])).unwrap();
        let other = of(&r).1;
        r.proof = proof_of(row).into();
        let purpose = keccak256("scaas.ua.purpose.pqz-pool.v1");
        assert_eq!(of(&r), (purpose, word(&row["digest"])));
        assert_ne!(of(&r).1, other, "the proof's hash is signed");
    }

    /// The proof whose hash `auth.json`'s row signs.
    fn proof_of(row: &Value) -> Vec<u8> {
        let f = file("pqz-pool/n2304-kmax4096/proofs/RAGEQUIT-PUB-A0C0L0U0-mds.bin.json");
        let proof = f["proof"].as_str().unwrap();
        let proof = alloy::primitives::hex::decode(proof).unwrap();
        assert_eq!(json!(keccak256(&proof)), row["value"]["proofHash"]);
        proof
    }
}
