// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Fable F-3 / cx D-12 (ZP-CZT-4, zether spec §8 invariant 7): no heap block that held a secret is freed unwiped. A spy
//! allocator scans every block freed while it is armed (a `Vec` that grows frees its old block through `dealloc`) for the
//! secret's 32 bytes: the key scalar `x` of a Schnorr signature, an auditor PoP, a burn, a transfer and a taxed payment's proof (the witness
//! bytes, the salt's input), and the EIP-2333 seed of a key derivation; and the bits of a hidden amount, a difference and the
//! remaining balance, one byte a bit, as arkworks' `to_bits_le` lays them out (Codex U2-1). One test, so no other test frees blocks meanwhile.
//! UNAUDITED.
use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicUsize, Ordering::SeqCst};

use ark_ff::Zero;
use rand_chacha::rand_core::SeedableRng;
use rand_chacha::ChaCha20Rng;
use zether_prover::bulletproofs::Gens;
use zether_prover::curve::{encode_scalar, Bls12381, Fr, G};
use zether_prover::elgamal::Ciphertext;
use zether_prover::keys::ZetherKey;
use zether_prover::tax::Block;
use zether_prover::tax_proof::{prove_tax, TaxPayment};
use zether_prover::zether::{prove_burn, prove_transfer, Binding, Header};

type C = Bls12381;

struct Spy;
static ARMED: AtomicBool = AtomicBool::new(false);
static HITS: AtomicUsize = AtomicUsize::new(0);
static PAT: [AtomicU8; 32] = [const { AtomicU8::new(0) }; 32];

unsafe impl GlobalAlloc for Spy {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        System.alloc(l)
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        if ARMED.load(SeqCst) && l.size() >= 32 {
            let b = std::slice::from_raw_parts(p, l.size());
            let first = PAT[0].load(SeqCst);
            if (0..=b.len() - 32)
                .any(|i| b[i] == first && (1..32).all(|j| b[i + j] == PAT[j].load(SeqCst)))
            {
                HITS.fetch_add(1, SeqCst);
            }
        }
        System.dealloc(p, l)
    }
}

#[global_allocator]
static A: Spy = Spy;

/// The freed blocks of `f` that held `secret`.
fn freed_holding(secret: [u8; 32], f: impl FnOnce()) -> usize {
    for (p, s) in PAT.iter().zip(secret) {
        p.store(s, SeqCst);
    }
    HITS.store(0, SeqCst);
    ARMED.store(true, SeqCst);
    f();
    ARMED.store(false, SeqCst);
    HITS.load(SeqCst)
}

fn header() -> Header {
    Header {
        chain_id: 31337,
        chain_uid: [0x24; 32],
        token: [0x11; 20],
        binding: Binding::Direct,
        send_counter: 3,
        acc_seq: 5,
        fee: 0,
        beneficiary: [0; 32],
        amount: 0,
        recipient: [0; 32],
        salt: [0; 16],
        memo_hash: [0; 32],
        valid_until_block: 1_000,
    }
}

#[test]
fn no_secret_is_freed_unwiped() {
    let seed: [u8; 64] = core::array::from_fn(|i| (i as u8).wrapping_mul(37).wrapping_add(11));
    let k = ZetherKey::<C>::conf(&seed, 60, 0).unwrap();
    let x = encode_scalar::<C>(&k.x);
    let mut rng = ChaCha20Rng::seed_from_u64(7);
    let mut hits = vec![];
    hits.push((
        "schnorr::sign",
        freed_holding(x, || {
            zether_prover::schnorr::sign(&k, &[0x5a; 32], &mut rng).unwrap();
        }),
    ));
    hits.push((
        "schnorr::auditor_pop",
        freed_holding(x, || {
            zether_prover::schnorr::auditor_pop(&k, &[0x5b; 32], &mut rng).unwrap();
        }),
    ));
    let ikm: [u8; 32] = seed[..32].try_into().unwrap();
    hits.push((
        "keys::hkdf_mod_r",
        freed_holding(ikm, || {
            zether_prover::keys::hkdf_mod_r::<C>(&seed, b"");
        }),
    ));
    let gens = Gens::<C>::new();
    let bal = 1_000u64;
    let acc = zether_prover::elgamal::encrypt(&k.y, bal, &Fr::<C>::from(987_654_321u64)).unwrap();
    let acc: Ciphertext<C> = acc;
    let to = ZetherKey::<C>::conf(&seed, 60, 1).unwrap();
    hits.push((
        "prove_burn",
        freed_holding(x, || {
            let mut h = header();
            (h.amount, h.recipient) = (10, [0x33; 32]);
            prove_burn(&gens, &k, h, acc, bal, &mut rng).unwrap();
        }),
    ));
    let mut sent = None;
    hits.push((
        "prove_transfer",
        freed_holding(x, || {
            sent = Some(
                prove_transfer(
                    &gens,
                    &k,
                    header(),
                    to.y,
                    G::<C>::zero(),
                    acc,
                    bal,
                    5,
                    &mut rng,
                )
                .unwrap(),
            );
        }),
    ));
    let tax = ZetherKey::<C>::conf(&seed, 60, 2).unwrap();
    let payment = TaxPayment {
        header: header(),
        block: Block {
            payee: to.ua(),
            tax_account: tax.ua(),
            ..Block::default()
        },
        tax_class: 1,
        payee: (to.y, 5),
        tax: (tax.y, 0),
        relay_fee: None,
        token_auditor: G::<C>::zero(),
        auditor: false,
        acc,
        balance: bal,
        reference: None,
        envelopes: Vec::new(),
    };
    hits.push((
        "prove_tax",
        freed_holding(x, || {
            assert!(prove_tax(&gens, &k, &payment, &mut rng).is_ok());
        }),
    ));
    // the first 32 bits of N − minAmt, T and b′ of a taxed payment, and of a transfer's amount and remaining balance
    let bits = |v: u64| -> [u8; 32] { core::array::from_fn(|i| (v >> i & 1) as u8) };
    let (n, t, big) = (0xa5c3_96e1u64, 0x9d2b_71f3u64, 1u64 << 40);
    let mut taxed = payment.clone();
    (taxed.block.tax_rate_hi, taxed.block.tax_cap) = (1_000_000, u64::MAX as u128);
    taxed.block.min_amt = 0x1234_5678;
    (taxed.payee.1, taxed.tax.1) = (n as u128 + 0x1234_5678, t as u128);
    taxed.balance = big;
    taxed.acc = zether_prover::elgamal::encrypt(&k.y, big, &Fr::<C>::from(5u64)).unwrap();
    let rest = big - (n + 0x1234_5678) - t;
    for (what, v) in [("N - minAmt", n), ("T", t), ("b'", rest)] {
        hits.push((
            what,
            freed_holding(bits(v), || {
                assert!(prove_tax(&gens, &k, &taxed, &mut rng).is_ok());
            }),
        ));
    }
    for (what, v) in [("a transfer's amount", n), ("a transfer's b'", big - n)] {
        hits.push((
            what,
            freed_holding(bits(v), || {
                let o = G::<C>::zero();
                prove_transfer(&gens, &k, header(), to.y, o, taxed.acc, big, n, &mut rng).unwrap();
            }),
        ));
    }
    // a recipient's KEM seed read by the opening command (review OS-1): decoded into its array, never a freed copy
    #[cfg(feature = "hazmat")]
    {
        let kem_seed: [u8; 96] =
            core::array::from_fn(|i| (i as u8).wrapping_mul(53).wrapping_add(7));
        let req = serde_json::json!({
            "curve": "bls12381", "chainId": 31337, "chainUid": format!("0x{}", hex::encode([0x24u8; 32])),
            "token": format!("0x{}", hex::encode([0x11u8; 20])),
            "taxedEntry": {"fromUA": format!("0x{}", hex::encode([1u8; 32])), "sendCounter": 3, "taxClass": 2,
                "feeLeg": false, "auditorOn": false, "envelopePayee": true, "envelopeTax": false,
                "payId": format!("0x{}", hex::encode([2u8; 32]))},
            "role": 0, "kemVersion": "3", "envelope": format!("0x{}", hex::encode([0u8; 1_680])),
            "recipientUA": format!("0x{}", hex::encode([3u8; 32])), "kemSeed": format!("0x{}", hex::encode(kem_seed)),
        })
        .to_string();
        let mut answer = String::new();
        hits.push((
            "openPayEnvelope's kemSeed",
            freed_holding(kem_seed[..32].try_into().unwrap(), || {
                answer = zether_prover::api::call("openPayEnvelope", &req).unwrap();
            }),
        ));
        assert_eq!(
            answer, r#"{"reference":null}"#,
            "the command ran to its answer"
        );
    }
    #[cfg(feature = "hazmat")]
    {
        use zether_prover::schnorr::{
            entry_ref, open_chaum_pedersen, open_sender_cp, Entry, OpeningKind,
        };
        let (st, _, w) = sent.as_ref().unwrap();
        let h = header();
        let e = Entry {
            chain_id: h.chain_id,
            chain_uid: h.chain_uid,
            token: h.token,
            entry_ref: entry_ref(h.chain_id, &h.chain_uid, &h.token, &k.ua(), h.send_counter),
            index: 0,
            y_t: st.y_t,
            c_out: st.c_out,
            d_out: st.d_out,
            y_a: st.y_a,
            c_aud: st.c_aud,
            d_aud: st.d_out,
        };
        hits.push((
            "open_chaum_pedersen",
            freed_holding(encode_scalar::<C>(&to.x), || {
                open_chaum_pedersen(&e, 5, OpeningKind::ReceiverX, &to, &mut rng).unwrap();
            }),
        ));
        hits.push((
            "open_sender_cp",
            freed_holding(encode_scalar::<C>(&w.s), || {
                open_sender_cp(&e, 5, &w.s, &mut rng).unwrap();
            }),
        ));
    }
    drop(sent);
    assert!(
        hits.iter().all(|(_, n)| *n == 0),
        "freed blocks holding the secret: {hits:?}"
    );
}
