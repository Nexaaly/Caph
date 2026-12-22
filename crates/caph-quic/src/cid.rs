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
/// Stamping XOR-masks `worker` with bytes `2..4` of the random CID and a
/// port-wide `secret`, placing the masked tag in bytes `0..2`. External
/// observers see uniformly random CIDs while any worker holding `secret`
/// recovers the owning worker index in O(1) without shared state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CidMint {
    worker: u16,
    secret: u16,
}

impl CidMint {
    pub const fn new(worker: u16, secret: u16) -> Self {
        CidMint { worker, secret }
    }

    pub const fn worker(&self) -> u16 {
        self.worker
    }

    pub const fn secret(&self) -> u16 {
        self.secret
    }

    /// Stamps this worker's masked tag into `cid[0..2]` using the random bytes
    /// already present in `cid[2..4]`.
    #[inline]
    pub fn stamp(&self, cid: &mut [u8; LOCAL_CID_LEN]) {
        let mask = u16::from_be_bytes([cid[2], cid[3]]);
        let tag = self.worker ^ mask ^ self.secret;
        cid[0..2].copy_from_slice(&tag.to_be_bytes());
    }

    /// Recovers the stamped worker index from `dcid` under `secret`, returning
    /// `None` if `dcid` is shorter than 4 bytes.
    #[inline]
    pub fn decode_worker(dcid: &[u8], secret: u16) -> Option<u16> {
        if dcid.len() < 4 {
            return None;
        }
        let tag = u16::from_be_bytes([dcid[0], dcid[1]]);
        let mask = u16::from_be_bytes([dcid[2], dcid[3]]);
        Some(tag ^ mask ^ secret)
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
    fn cid_mint_stamps_and_decodes_worker_tag() {
        let secret = 0x5a9c;
        for worker in [0u16, 1, 7, 15, 63, 0xffff] {
            let mint = CidMint::new(worker, secret);
            assert_eq!((mint.worker(), mint.secret()), (worker, secret));
            let mut raw = [0x11, 0x22, 0xab, 0xcd, 0x01, 0x02, 0x03, 0x04];
            mint.stamp(&mut raw);
            let expected_tag = worker ^ 0xabcd ^ secret;
            assert_eq!(&raw[0..2], &expected_tag.to_be_bytes());
            assert_eq!(&raw[2..], &[0xab, 0xcd, 0x01, 0x02, 0x03, 0x04]);
            assert_eq!(CidMint::decode_worker(&raw, secret), Some(worker));
            assert_eq!(CidMint::decode_worker(&raw[..4], secret), Some(worker));
            assert_ne!(
                CidMint::decode_worker(&raw, secret ^ 1),
                Some(worker),
                "wrong secret must not decode to the same worker"
            );

            let cid = mint.generate();
            assert_eq!(cid.len(), LOCAL_CID_LEN);
            assert_eq!(CidMint::decode_worker(cid.as_slice(), secret), Some(worker));
        }
        assert_eq!(CidMint::decode_worker(&[], secret), None);
        assert_eq!(CidMint::decode_worker(&[1, 2, 3], secret), None);
    }
}
