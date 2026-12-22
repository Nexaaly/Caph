//! Our connection IDs (RFC 9000 section 5.1) and their stateless reset
//! tokens (section 10.3.2).
//!
//! Every ID we issue is [`LOCAL_CID_LEN`] random bytes, so a short header's
//! Destination Connection ID length is known without per-connection state.
//! Reset tokens are an HMAC of the ID under an endpoint secret: any process
//! holding the secret can recompute a token without remembering it, and a
//! token reveals nothing about the ID's other tokens (section 10.3.2).

use aws_lc_rs::hmac;

use crate::packet::ConnectionId;

pub const LOCAL_CID_LEN: usize = 8;

/// Worker-tag encoder for [`LOCAL_CID_LEN`]-byte local connection IDs.
///
/// Stamping computes a 16-bit SipHash-2-4 PRF mask over the 6 random bytes
/// `cid[2..8]` under a per-port 128-bit secret `key`, then XORs `worker` with
/// that mask into `cid[0..2]`. External observers without `key` cannot
/// correlate CIDs belonging to the same worker across rotations (RFC 9000
/// section 5.1), while any worker holding `key` recovers the owning worker
/// index in O(1) without shared state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CidMint {
    worker: u16,
    key: [u64; 2],
}

#[inline]
fn sipround(v0: &mut u64, v1: &mut u64, v2: &mut u64, v3: &mut u64) {
    *v0 = v0.wrapping_add(*v1);
    *v1 = v1.rotate_left(13) ^ *v0;
    *v0 = v0.rotate_left(32);
    *v2 = v2.wrapping_add(*v3);
    *v3 = v3.rotate_left(16) ^ *v2;
    *v0 = v0.wrapping_add(*v3);
    *v3 = v3.rotate_left(21) ^ *v0;
    *v2 = v2.wrapping_add(*v1);
    *v1 = v1.rotate_left(17) ^ *v2;
    *v2 = v2.rotate_left(32);
}

/// Pure-Rust SipHash-2-4 over the 6 random tail bytes of a local CID.
#[inline]
fn siphash24_6(key: [u64; 2], msg: &[u8; 6]) -> u64 {
    let mut v0 = 0x736f_6d65_7073_6575u64 ^ key[0];
    let mut v1 = 0x646f_7261_6e64_6f6du64 ^ key[1];
    let mut v2 = 0x6c79_6765_6e65_7261u64 ^ key[0];
    let mut v3 = 0x7465_6462_7974_6573u64 ^ key[1];
    let b =
        (6u64 << 56) | u64::from_le_bytes([msg[0], msg[1], msg[2], msg[3], msg[4], msg[5], 0, 0]);
    v3 ^= b;
    sipround(&mut v0, &mut v1, &mut v2, &mut v3);
    sipround(&mut v0, &mut v1, &mut v2, &mut v3);
    v0 ^= b;
    v2 ^= 0xff;
    sipround(&mut v0, &mut v1, &mut v2, &mut v3);
    sipround(&mut v0, &mut v1, &mut v2, &mut v3);
    sipround(&mut v0, &mut v1, &mut v2, &mut v3);
    sipround(&mut v0, &mut v1, &mut v2, &mut v3);
    v0 ^ v1 ^ v2 ^ v3
}

/// Generates a random 128-bit per-port SipHash-2-4 key for [`CidMint`].
pub fn cid_key() -> [u64; 2] {
    let bytes = random::<16>();
    [
        u64::from_le_bytes(bytes[0..8].try_into().expect("8 bytes")),
        u64::from_le_bytes(bytes[8..16].try_into().expect("8 bytes")),
    ]
}

impl CidMint {
    pub const fn new(worker: u16, key: [u64; 2]) -> Self {
        CidMint { worker, key }
    }

    pub const fn worker(&self) -> u16 {
        self.worker
    }

    pub const fn key(&self) -> [u64; 2] {
        self.key
    }

    /// Stamps this worker's SipHash-2-4 masked tag into `cid[0..2]` using the
    /// 6 random bytes already present in `cid[2..8]`.
    #[inline]
    pub fn stamp(&self, cid: &mut [u8; LOCAL_CID_LEN]) {
        let tail: &[u8; 6] = cid[2..LOCAL_CID_LEN].try_into().expect("6 tail bytes");
        let mask = siphash24_6(self.key, tail) as u16;
        let tag = self.worker ^ mask;
        cid[0..2].copy_from_slice(&tag.to_be_bytes());
    }

    /// Recovers the stamped worker index from `dcid` under `key`, returning
    /// `None` if `dcid` is shorter than [`LOCAL_CID_LEN`].
    #[inline]
    pub fn decode_worker(dcid: &[u8], key: [u64; 2]) -> Option<u16> {
        if dcid.len() < LOCAL_CID_LEN {
            return None;
        }
        let tag = u16::from_be_bytes([dcid[0], dcid[1]]);
        let tail: &[u8; 6] = dcid[2..LOCAL_CID_LEN].try_into().ok()?;
        let mask = siphash24_6(key, tail) as u16;
        Some(tag ^ mask)
    }

    /// Generates a fresh random [`LOCAL_CID_LEN`]-byte connection ID stamped
    /// for this worker.
    pub fn generate(&self) -> ConnectionId {
        let mut bytes = [0u8; LOCAL_CID_LEN];
        aws_lc_rs::rand::fill(&mut bytes).expect("system randomness");
        self.stamp(&mut bytes);
        ConnectionId::new(&bytes).expect("short enough")
    }
}

/// A fresh random connection ID of [`LOCAL_CID_LEN`] bytes.
pub fn generate() -> ConnectionId {
    let mut bytes = [0u8; LOCAL_CID_LEN];
    aws_lc_rs::rand::fill(&mut bytes).expect("system randomness");
    ConnectionId::new(&bytes).expect("short enough")
}

/// A fresh random connection ID of [`LOCAL_CID_LEN`] bytes, stamped with
/// `mint` when provided.
pub fn generate_with(mint: Option<CidMint>) -> ConnectionId {
    match mint {
        Some(m) => m.generate(),
        None => generate(),
    }
}

/// Random bytes, for PATH_CHALLENGE data and secrets.
pub fn random<const N: usize>() -> [u8; N] {
    let mut bytes = [0u8; N];
    aws_lc_rs::rand::fill(&mut bytes).expect("system randomness");
    bytes
}

/// The endpoint secret reset tokens derive from.
pub fn reset_key() -> hmac::Key {
    hmac::Key::new(hmac::HMAC_SHA256, &random::<32>())
}

pub fn reset_token(key: &hmac::Key, id: &ConnectionId) -> [u8; 16] {
    let tag = hmac::sign(key, id.as_slice());
    tag.as_ref()[..16].try_into().expect("SHA-256 is 32 bytes")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_are_random_and_tokens_deterministic() {
        let (a, b) = (generate(), generate());
        assert_eq!(a.len(), LOCAL_CID_LEN);
        assert_ne!(a, b);
        let key = reset_key();
        assert_eq!(reset_token(&key, &a), reset_token(&key, &a));
        assert_ne!(reset_token(&key, &a), reset_token(&key, &b));
        assert_ne!(
            reset_token(&reset_key(), &a),
            reset_token(&key, &a),
            "tokens depend on the secret"
        );
    }

    #[test]
    fn siphash24_matches_reference_vector() {
        let key = [0x0706_0504_0302_0100u64, 0x0f0e_0d0c_0b0a_0908u64];
        assert_eq!(siphash24_6(key, &[0, 1, 2, 3, 4, 5]), 0xcbc9_466e_58fe_e3ce);
    }

    #[test]
    fn cid_mint_stamps_and_decodes_worker_tag_without_xor_correlation() {
        let key = [0x0123_4567_89ab_cdef, 0xfedc_ba98_7654_3210];
        for worker in [0u16, 1, 7, 15, 63, 0xffff] {
            let mint = CidMint::new(worker, key);
            assert_eq!((mint.worker(), mint.key()), (worker, key));
            let mut raw = [0x11, 0x22, 0xab, 0xcd, 0x01, 0x02, 0x03, 0x04];
            mint.stamp(&mut raw);
            let expected_mask = siphash24_6(key, &[0xab, 0xcd, 0x01, 0x02, 0x03, 0x04]) as u16;
            let expected_tag = worker ^ expected_mask;
            assert_eq!(&raw[0..2], &expected_tag.to_be_bytes());
            assert_eq!(&raw[2..], &[0xab, 0xcd, 0x01, 0x02, 0x03, 0x04]);
            assert_eq!(CidMint::decode_worker(&raw, key), Some(worker));
            assert_ne!(
                CidMint::decode_worker(&raw, [key[0] ^ 1, key[1]]),
                Some(worker),
                "wrong key must not decode to the same worker"
            );

            let cid = mint.generate();
            assert_eq!(cid.len(), LOCAL_CID_LEN);
            assert_eq!(CidMint::decode_worker(cid.as_slice(), key), Some(worker));
        }

        // Verify two CIDs from the same worker do NOT share a static
        // `cid[0..2] ^ cid[2..4]` constant (unlike naive XOR masking).
        let mint = CidMint::new(3, key);
        let mut xors = std::collections::HashSet::new();
        for _ in 0..16 {
            let c = mint.generate();
            let b = c.as_slice();
            let pair = u16::from_be_bytes([b[0], b[1]]) ^ u16::from_be_bytes([b[2], b[3]]);
            xors.insert(pair);
        }
        assert!(
            xors.len() > 1,
            "PRF-masked CIDs must not share a constant cid[0..2] ^ cid[2..4]"
        );

        assert_eq!(CidMint::decode_worker(&[], key), None);
        assert_eq!(CidMint::decode_worker(&[1, 2, 3, 4, 5, 6, 7], key), None);
    }
}
