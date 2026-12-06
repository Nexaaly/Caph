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

/// A fresh random connection ID of [`LOCAL_CID_LEN`] bytes.
pub fn generate() -> ConnectionId {
    let mut bytes = [0u8; LOCAL_CID_LEN];
    aws_lc_rs::rand::fill(&mut bytes).expect("system randomness");
    ConnectionId::new(&bytes).expect("short enough")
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
}
