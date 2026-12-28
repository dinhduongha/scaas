// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
// A hidden deposit's step-1 credit on an opening token (PQP-0020), as the chain keeps it (`#[path]` module of the tests that
// read one; feature `vectors`): the depositor's side of `pqz-ffi` makes the leg under `pk_pool` and the auditor's key and the
// auditor's opening `O_a` over it, and the op blob is laid out here (CTR-PQZ-0040). UNAUDITED.
#![allow(dead_code)]
use crate::pool_link::{token, AUD};
use crate::pool_sink::{pk_pool, sink};
use crate::pqz_chain::{TOKEN, UID};
use pqz_ffi::opening::{self as op, Party, Role};
use pqz_ffi::stmt::PK_BYTES;
use scaas_ua::pqz3k::{PqzKeyHandle, Refused, LAYOUT};

pub const AMOUNT: u64 = 0x0102_0304;
type Pk = Box<[u8; PK_BYTES]>;

/// One step-1 credit as the chain keeps it: the parts of its op blob, and the seed its openings come from.
#[derive(Clone)]
pub struct Sink {
    u: Pk,
    pub v_t: [u8; 128],
    pub v_a: Option<[u8; 128]>,
    pub to: [u8; 32],
    pub o_t: Vec<u8>,
    pub o_a: Vec<u8>,
    kv: u64,
    pub seed_leg: [u8; 32],
    pk_t: Pk,
    pk_a: Pk,
    pub kem_a: Vec<u8>,
}

pub fn array(v: Vec<u8>) -> Pk {
    v.into_boxed_slice().try_into().unwrap()
}

impl Sink {
    /// A credit of [`AMOUNT`] to `to` under `pk_t`, its auditor `k`.
    pub fn of(k: &PqzKeyHandle, to: [u8; 32], pk_t: Pk) -> Sink {
        Sink::made(Some(k), to, pk_t)
    }
    /// A credit to the sink without an auditor's copy.
    pub fn alone() -> Sink {
        Sink::made(None, sink(), array(pk_pool(token().set, &UID)))
    }
    fn made(k: Option<&PqzKeyHandle>, to: [u8; 32], pk_t: Pk) -> Sink {
        let own = pqz_ffi::pqzl::keygen(&[0x46; 32]).unwrap();
        let pk_a = k.map(|k| array(k.pk()));
        let d = core::array::from_fn(|i| ((AMOUNT >> (4 * i)) & 15) as u8);
        let s = op::enc_split(
            &own.pk,
            [2; 16],
            &to,
            &pk_t,
            d,
            pk_a.as_deref(),
            &[0x77; 32],
        );
        let s = s.unwrap().unwrap();
        let mut c = Sink {
            u: Box::new(*s.leg.u),
            v_t: s.leg.vs[0],
            v_a: s.leg.vs.get(1).copied(),
            to,
            o_t: vec![0; op::OPENING],
            o_a: vec![],
            kv: k.map_or(0, |k| k.version()),
            seed_leg: s.seed_leg,
            pk_t,
            pk_a: pk_a.unwrap_or_else(|| array(vec![0; PK_BYTES])),
            kem_a: k.map_or(vec![], |k| k.open_kem_pk()),
        };
        if k.is_some() {
            c.o_a = c.sealed(Role::Auditor, &c.kem_a, &AUD);
        }
        c
    }
    pub fn new(k: &PqzKeyHandle) -> Sink {
        Sink::of(k, sink(), array(pk_pool(token().set, &UID)))
    }
    /// The seed sealed to `kem` as `role` over the credit's present ciphertexts.
    pub fn sealed(&self, role: Role, kem: &[u8], ua: &[u8; 32]) -> Vec<u8> {
        let party = |ua, pk, v, kem_pk, key_version| Party {
            ua,
            key_version,
            pk,
            kem_pk,
            v,
            opening: &[],
        };
        let c = op::Credit {
            chain_uid: &UID,
            token: &TOKEN,
            u: &self.u,
            to: party(ua, &self.pk_t, &self.v_t, kem, 0),
            auditor: self
                .v_a
                .as_ref()
                .map(|v| party(ua, &self.pk_a, v, kem, self.kv)),
        };
        let p = match role {
            Role::Recipient => c.to,
            _ => c.auditor.unwrap(),
        };
        op::seal(role, &c, &p, &self.seed_leg).unwrap()
    }
    /// `STOP ‖ data` of op 1's blob on an opening token (CTR-PQZ-0040).
    pub fn code(&self) -> Vec<u8> {
        let mut b = vec![0u8];
        b.extend([0x5a; 16]);
        b.extend(op::pack(&self.u[..]));
        b.extend(op::pack(&self.v_t));
        if let Some(v) = &self.v_a {
            b.extend(op::pack(v));
        }
        b.extend(self.to);
        b.extend(op::pack(&self.u[..])); // the sender's own part, not read
        b.extend(op::pack(&self.v_t));
        b.extend(&self.o_t);
        if self.v_a.is_some() {
            b.extend(&self.o_a);
        }
        b.extend([0x0e; 32]);
        b.extend(0u64.to_be_bytes()); // the sink has no key version
        if self.v_a.is_some() {
            b.extend(self.kv.to_be_bytes());
        }
        b.extend([&[0x0c; 32][..], &9u64.to_be_bytes(), &[1]].concat()); // the depositor's debit 9 (PFS-0003)
        b.push(1 + u8::from(self.v_a.is_some()));
        b
    }
    pub fn read(&self, k: &PqzKeyHandle) -> Result<Option<u64>, Refused> {
        k.read_sink_credit(&TOKEN, &word(16, 16 + LAYOUT.pkp, false), &self.code())
    }
}

/// `PqzPoolStore.SinkCredit` as its slot holds it: `blob` lowest, `uOff`, `vOff`, `consumed`.
pub fn word(u_off: usize, v_off: usize, consumed: bool) -> [u8; 32] {
    let mut w = [0u8; 32];
    w[12..].copy_from_slice(&[0x5e; 20]);
    w[10..12].copy_from_slice(&u16::try_from(u_off).unwrap().to_be_bytes());
    w[8..10].copy_from_slice(&u16::try_from(v_off).unwrap().to_be_bytes());
    w[7] = u8::from(consumed);
    w
}
