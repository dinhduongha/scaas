// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The process's one sealer of PQZ openings (`facade/pqz_sealer.rs`; CTR-PQZ-0040): the crate makes exactly one, and the way
//! to it tells a repeated seed from a full table. In a process of its own: the full table stays full.
use std::path::Path;

/// The code of `s` with its comments left out.
fn code(s: &str) -> String {
    s.lines()
        .map(|l| l.split("//").next().unwrap_or_default())
        .collect::<Vec<_>>()
        .join("\n")
}
/// How often the word `w` stands in `s`.
fn words(s: &str, w: &str) -> usize {
    s.split(|c: char| !(c.is_alphanumeric() || c == '_'))
        .filter(|x| *x == w)
        .count()
}
/// Every `.rs` file under `d` with its code.
fn sources(d: &Path, out: &mut Vec<(String, String)>) {
    for e in std::fs::read_dir(d).unwrap() {
        let p = e.unwrap().path();
        if p.is_dir() {
            sources(&p, out);
        } else if p.extension().is_some_and(|x| x == "rs") {
            let s = code(&std::fs::read_to_string(&p).unwrap());
            out.push((p.file_name().unwrap().to_str().unwrap().to_owned(), s));
        }
    }
}

/// `Sealer` is named by its home alone, there by its import and its one static, and that module's name for it is not
/// re-exported: no other code of the crate can make a second one. pqz-ffi's `opening` is imported whole nowhere (a glob
/// would bring the type in unnamed).
#[test]
fn the_crate_makes_one_sealer() {
    let mut all = vec![];
    sources(&Path::new(env!("CARGO_MANIFEST_DIR")).join("src"), &mut all);
    assert!(all.len() > 50, "the crate's sources: {}", all.len());
    let named: Vec<_> = all
        .iter()
        .map(|(f, s)| (f.as_str(), words(s, "Sealer")))
        .filter(|(_, n)| *n > 0)
        .collect();
    assert_eq!(named, [("pqz_sealer.rs", 2)]);
    let home = &all.iter().find(|(f, _)| f == "pqz_sealer.rs").unwrap().1;
    assert!(
        home.contains("static SEALER: LazyLock<Mutex<Sealer>> = LazyLock::new(Mutex::default);")
    );
    for (f, s) in &all {
        assert!(
            !s.contains("opening::*"),
            "{f}: a glob of pqz-ffi's opening"
        );
    }
}

#[cfg(feature = "vectors")]
mod seals {
    use pqz_ffi::opening::{enc_split, open_kem_pk, seal, Credit, Party, Role, Split, SEALER_CAP};
    use pqz_ffi::pqzl::{keygen, PK_BYTES};
    use scaas_ua::facade::{vectors_seal_leg, vectors_seals};
    use scaas_ua::wallet::Error;

    struct Fx {
        pk_f: Box<[u8; PK_BYTES]>,
        pk_t: Box<[u8; PK_BYTES]>,
        kem_t: Vec<u8>,
    }
    const TO: [u8; 32] = [0x11; 32];

    impl Fx {
        fn split(&self, seed: &[u8; 32], d: u8) -> Split {
            enc_split(&self.pk_f, [1; 16], &TO, &self.pk_t, [d; 16], None, seed)
                .unwrap()
                .unwrap()
        }
        fn credit<'a>(&'a self, s: &'a Split) -> Credit<'a> {
            Credit {
                chain_uid: &[0xC1; 32],
                token: &[0x70; 20],
                u: &s.leg.u,
                to: Party {
                    ua: &TO,
                    key_version: 0,
                    pk: &self.pk_t,
                    kem_pk: &self.kem_t,
                    v: &s.leg.vs[0],
                    opening: &[],
                },
                auditor: None,
            }
        }
        fn seal(&self, seed: &[u8; 32], s: &Split) -> Result<Vec<u8>, Error> {
            vectors_seal_leg(
                seed,
                Role::Recipient,
                &self.credit(s),
                &s.own.u,
                &s.own.vs[0],
            )
        }
    }

    /// One credit of a seed is sealed, again too, with pqz-ffi's own bytes; a second amount under it is `PqzSeedReused`; an
    /// auditor's opening of a credit without one is `InternalFault`. After [`SEALER_CAP`] seeds a new one is
    /// `PqzSealerUnusable`, the first credit still answered.
    #[test]
    fn a_repeated_seed_and_a_full_sealer_are_two_errors() {
        let f = Fx {
            pk_f: keygen(&[1; 32]).unwrap().pk.clone(),
            pk_t: keygen(&[2; 32]).unwrap().pk.clone(),
            kem_t: open_kem_pk(&[7; 96]),
        };
        let first = [0xEE; 32];
        let (s, other) = (f.split(&first, 3), f.split(&first, 4));
        let c = f.credit(&s);
        let want = seal(Role::Recipient, &c, &c.to, &s.seed_leg).unwrap();
        assert_eq!(f.seal(&first, &s), Ok(want.clone()), "control");
        assert_eq!(f.seal(&first, &s), Ok(want.clone()), "the same credit");
        assert_eq!(f.seal(&first, &other), Err(Error::PqzSeedReused));
        assert_eq!(
            vectors_seal_leg(&first, Role::Auditor, &c, &s.own.u, &s.own.vs[0]),
            Err(Error::InternalFault),
            "no auditor copy"
        );
        assert_eq!(vectors_seals(), 4, "each call counted");
        let seed = |i: usize| -> [u8; 32] {
            let mut b = [0; 32];
            b[..8].copy_from_slice(&(i as u64).to_be_bytes());
            b
        };
        for i in 1..SEALER_CAP {
            let e = seed(i);
            assert!(f.seal(&e, &f.split(&e, 5)).is_ok(), "seed {i}");
        }
        let e = seed(SEALER_CAP);
        assert_eq!(f.seal(&e, &f.split(&e, 5)), Err(Error::PqzSealerUnusable));
        assert_eq!(f.seal(&first, &s), Ok(want), "the first credit again");
        assert_eq!(f.seal(&first, &other), Err(Error::PqzSeedReused));
    }
}
