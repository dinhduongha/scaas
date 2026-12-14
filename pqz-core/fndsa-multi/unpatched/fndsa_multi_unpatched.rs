// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! scaas pqz-core/fndsa-multi/unpatched (spec CTR-PQZ-0054, the row "a proof made by the unpatched pin"): copied by
//! make.sh into a scratch copy of the pristine Aerie at 49b6c21 as an example of aerie-prover. It reads make.sh's
//! request (line 1: the message; then one `sk pk` per record, 0x-hex), signs every record with fn-dsa (the upstream
//! pin's signer: FN-DSA framing, empty context, raw message), proves with the unpatched prover and prints the proof as
//! 0x-hex. Test keys only. UNAUDITED.
use aerie_falcon::{
    AggregationRecord, AggregationStatement, CanonicalPublicKeyBytes, CanonicalSignatureBytes,
    Falcon512,
};
use aerie_prover::{prove_aggregate, AggregationWitness, FalconAggregateSetup};
use fn_dsa::{
    signature_size, CryptoRng, DomainContext, RngCore, SigningKey, SigningKey512, HASH_ID_RAW,
};

/// SplitMix64: the signer's salts and sampler seeds (a made-once negative; no secret).
struct Rng(u64);

impl RngCore for Rng {
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
    fn next_u32(&mut self) -> u32 {
        self.next_u64() as u32
    }
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        dest.iter_mut().for_each(|b| *b = self.next_u64() as u8);
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), fn_dsa::RngError> {
        self.fill_bytes(dest);
        Ok(())
    }
}

impl CryptoRng for Rng {}

fn unhex(s: &str) -> Vec<u8> {
    let s = s.strip_prefix("0x").expect("0x-hex");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
        .collect()
}

fn main() {
    let path = std::env::args().nth(1).expect("the request file");
    let text = std::fs::read_to_string(path).expect("read the request");
    let mut lines = text.lines();
    let message = unhex(lines.next().expect("the message"));
    let mut rng = Rng(0x5ca5_f0d5_a000_0008);
    let (mut records, mut signatures) = (Vec::new(), Vec::new());
    for line in lines {
        let (sk, pk) = line.split_once(' ').expect("sk pk");
        let mut signer =
            SigningKey512::decode(&unhex(sk)).expect("fn-dsa decodes the round-3 private key");
        let mut signature = vec![0; signature_size(9)];
        signer.sign(
            &mut rng,
            &DomainContext(b""),
            &HASH_ID_RAW,
            &message,
            &mut signature,
        );
        let key = CanonicalPublicKeyBytes::<Falcon512>::parse(&unhex(pk)).expect("key");
        records.push(AggregationRecord::new(key, message.clone()).expect("record"));
        signatures
            .push(CanonicalSignatureBytes::<Falcon512>::parse(&signature).expect("signature"));
    }
    let setup = FalconAggregateSetup::<Falcon512>::new(records.len()).expect("setup");
    let statement = AggregationStatement::new(records).expect("statement");
    let witness = AggregationWitness::new(signatures).expect("witness");
    let proof = prove_aggregate(&setup, &statement, &witness).expect("the unpatched prover proves");
    let mut out = String::from("0x");
    proof.iter().for_each(|b| out.push_str(&format!("{b:02x}")));
    println!("{out}");
}
