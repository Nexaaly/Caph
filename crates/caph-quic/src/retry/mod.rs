//! Stateless QUIC Retry packets, Retry Integrity Tags, and authenticated
//! single-use Retry tokens (RFC 9000 sections 8.1.1, 8.1.2, 8.1.4, 17.2.5;
//! RFC 9001 section 5.8).
//!
//! Invariants kept here:
//! - Sans-IO: timestamps are derived from an injected monotonic `Instant`
//!   relative to construction time, never wall clocks or sockets.
//! - Retry tokens are encrypted and integrity-protected with ephemeral
//!   256-bit AES-256-GCM keys rotated periodically (`current` plus `previous`
//!   for in-flight retries across a rotation boundary).
//! - Each token binds the canonicalized client IP (`to_canonical()`) and UDP
//!   source port (RFC 9000 section 8.1.4), the Retry Source Connection ID
//!   (which becomes the retried Initial's wire DCID), the Original Destination
//!   Connection ID, and the issue timestamp.
//! - Anti-replay lives in `replay.rs`: a fixed-capacity ring buffer indexed by
//!   an open-addressed hash table with backward-shift deletion.
//! - Stateless rejection of invalid Retry tokens emits a compact,
//!   non-ack-eliciting Initial `CONNECTION_CLOSE` (`INVALID_TOKEN`, `0x0b`),
//!   respecting the RFC 9000 section 8.1 anti-amplification rule.

mod replay;
#[cfg(test)]
mod tests;

use std::{
    net::{IpAddr, SocketAddr},
    sync::LazyLock,
    time::{Duration, Instant},
};

use aws_lc_rs::{
    aead::{AES_128_GCM, AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey},
    rand::{SecureRandom, SystemRandom},
};

use self::replay::ReplayFilter;
use crate::{
    crypto,
    error::code,
    frame,
    packet::{self, ConnectionId, Kind, MAX_CID_LEN, VERSION_1},
};

/// RFC 9001 section 5.8: Retry Integrity Tag length (AES-128-GCM tag).
pub const RETRY_TAG_LEN: usize = 16;

/// RFC 9001 section 5.8: fixed AEAD_AES_128_GCM secret key for QUIC v1 Retry.
const RETRY_INTEGRITY_KEY: [u8; 16] = [
    0xbe, 0x0c, 0x69, 0x0b, 0x9f, 0x66, 0x57, 0x5a, 0x1d, 0x76, 0x6b, 0x54, 0xe3, 0x68, 0xc8, 0x4e,
];

/// RFC 9001 section 5.8: fixed 96-bit nonce for QUIC v1 Retry.
const RETRY_INTEGRITY_NONCE: [u8; 12] = [
    0x46, 0x15, 0x99, 0xd3, 0x5d, 0x63, 0x2b, 0xf2, 0x23, 0x98, 0x25, 0xbb,
];

/// Pre-expanded AES-128-GCM key for RFC 9001 section 5.8 Retry Integrity Tags.
static RETRY_INTEGRITY_AEAD: LazyLock<LessSafeKey> = LazyLock::new(|| {
    let unbound = UnboundKey::new(&AES_128_GCM, &RETRY_INTEGRITY_KEY)
        .expect("RFC 9001 section 5.8 key is 16 bytes");
    LessSafeKey::new(unbound)
});

/// Default rotation interval for ephemeral AES-256-GCM token keys.
pub const DEFAULT_KEY_ROTATION: Duration = Duration::from_secs(30);
/// Default maximum lifetime of a stateless Retry token (RFC 9000 section 8.1.4).
pub const DEFAULT_MAX_TOKEN_AGE: Duration = Duration::from_secs(30);
/// Default fixed capacity of the O(1) anti-replay nonce filter (~384 KiB).
pub const DEFAULT_REPLAY_CAPACITY: usize = 16_384;

/// Token kind prefix (RFC 9000 section 8.1.1: distinguishes Retry tokens from
/// any future NEW_TOKEN format).
const RETRY_TOKEN_VERSION: u8 = 0x01;
pub(super) const TOKEN_NONCE_LEN: usize = 12;
const TOKEN_TAG_LEN: usize = 16;
/// Encrypted payload header: 8-byte BE issued_ms + 1-byte odcid_len.
const PLAINTEXT_FIXED_LEN: usize = 8 + 1;
const MIN_TOKEN_LEN: usize = 1 + TOKEN_NONCE_LEN + PLAINTEXT_FIXED_LEN + TOKEN_TAG_LEN;
const MAX_PLAINTEXT_LEN: usize = PLAINTEXT_FIXED_LEN + MAX_CID_LEN;
const MAX_TOKEN_LEN: usize = 1 + TOKEN_NONCE_LEN + MAX_PLAINTEXT_LEN + TOKEN_TAG_LEN;
/// Max AAD: version (1) + ip_family (1) + ipv6 (16) + port (2) + retry_scid_len (1) + retry_scid (20).
const MAX_AAD_LEN: usize = 1 + 1 + 16 + 2 + 1 + MAX_CID_LEN;

/// Why a Retry token failed validation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TokenError {
    /// Malformed format, wrong version, bad tag, wrong client IP/port or DCID,
    /// or sealed with an unknown or rotated-out key.
    Invalid,
    /// Valid cryptographic token whose lifetime has elapsed.
    Expired,
    /// Valid token whose nonce was already redeemed once.
    Replayed,
}

/// A parsed and integrity-verified QUIC v1 Retry packet (RFC 9000 section 17.2.5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RetryPacket<'a> {
    pub unused: u8,
    pub dcid: ConnectionId,
    pub scid: ConnectionId,
    pub token: &'a [u8],
}

/// Computes the 16-byte Retry Integrity Tag (RFC 9001 section 5.8) over the
/// Retry Pseudo-Packet formed by prepending `odcid` (length-prefixed) to
/// `retry_without_tag`.
pub fn retry_integrity_tag(odcid: &ConnectionId, retry_without_tag: &[u8]) -> [u8; RETRY_TAG_LEN] {
    let mut pseudo = Vec::with_capacity(1 + odcid.len() + retry_without_tag.len());
    pseudo.push(odcid.len() as u8);
    pseudo.extend_from_slice(odcid.as_slice());
    pseudo.extend_from_slice(retry_without_tag);
    let nonce = Nonce::assume_unique_for_key(RETRY_INTEGRITY_NONCE);
    let tag = RETRY_INTEGRITY_AEAD
        .seal_in_place_separate_tag(nonce, Aad::from(&pseudo), &mut [])
        .expect("AES-128-GCM tag computation with empty plaintext cannot fail");
    tag.as_ref()
        .try_into()
        .expect("AES-128-GCM tag is 16 bytes")
}

/// Verifies a Retry Integrity Tag in constant time (RFC 9001 section 5.8).
pub fn verify_retry_integrity_tag(
    odcid: &ConnectionId,
    retry_without_tag: &[u8],
    tag: &[u8],
) -> bool {
    let Ok(mut tag_buf): Result<[u8; RETRY_TAG_LEN], _> = tag.try_into() else {
        return false;
    };
    let mut pseudo = Vec::with_capacity(1 + odcid.len() + retry_without_tag.len());
    pseudo.push(odcid.len() as u8);
    pseudo.extend_from_slice(odcid.as_slice());
    pseudo.extend_from_slice(retry_without_tag);
    let nonce = Nonce::assume_unique_for_key(RETRY_INTEGRITY_NONCE);
    RETRY_INTEGRITY_AEAD
        .open_in_place(nonce, Aad::from(&pseudo), &mut tag_buf)
        .is_ok()
}

/// Writes a QUIC v1 Retry packet into `out` (RFC 9000 section 17.2.5 and
/// RFC 9001 section 5.8).
///
/// `odcid` is the Destination Connection ID from the client's Initial packet
/// (included only in the Retry Pseudo-Packet for the integrity tag).
/// `dcid` is the client's Source Connection ID.
/// `scid` is the server-chosen Retry Source Connection ID (must differ from `odcid`).
/// `token` must be non-empty (RFC 9000 section 17.2.5.2).
pub fn write_retry_packet(
    out: &mut Vec<u8>,
    odcid: &ConnectionId,
    dcid: &ConnectionId,
    scid: &ConnectionId,
    token: &[u8],
    unused: u8,
) {
    debug_assert!(
        !token.is_empty(),
        "RFC 9000 section 17.2.5.2: non-empty Retry token"
    );
    debug_assert_ne!(
        scid, odcid,
        "RFC 9000 section 17.2.5.1: Retry SCID must differ from ODCID"
    );
    let start = out.len();
    // Header Form (1) = 1, Fixed Bit (1) = 1, Long Packet Type (2) = 3, Unused (4).
    out.push(0xf0 | (unused & 0x0f));
    out.extend_from_slice(&VERSION_1.to_be_bytes());
    out.push(dcid.len() as u8);
    out.extend_from_slice(dcid.as_slice());
    out.push(scid.len() as u8);
    out.extend_from_slice(scid.as_slice());
    out.extend_from_slice(token);
    let tag = retry_integrity_tag(odcid, &out[start..]);
    out.extend_from_slice(&tag);
}

/// Builds a QUIC v1 Retry packet in a fresh buffer.
pub fn build_retry_packet(
    odcid: &ConnectionId,
    dcid: &ConnectionId,
    scid: &ConnectionId,
    token: &[u8],
    unused: u8,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(7 + dcid.len() + scid.len() + token.len() + RETRY_TAG_LEN);
    write_retry_packet(&mut out, odcid, dcid, scid, token, unused);
    out
}

/// Parses and authenticates a QUIC v1 Retry packet against `odcid`
/// (RFC 9000 section 17.2.5.2, RFC 9001 section 5.8).
pub fn parse_retry_packet<'a>(datagram: &'a [u8], odcid: &ConnectionId) -> Option<RetryPacket<'a>> {
    let first = *datagram.first()?;
    // Header Form = 1, Fixed Bit = 1, Long Packet Type = 3 -> top nibble 0xf.
    if first & 0xf0 != 0xf0 {
        return None;
    }
    let version = u32::from_be_bytes(datagram.get(1..5)?.try_into().ok()?);
    if version != VERSION_1 {
        return None;
    }
    let mut pos = 5;
    let dcid_len = usize::from(*datagram.get(pos)?);
    pos += 1;
    let dcid = ConnectionId::new(datagram.get(pos..pos + dcid_len)?)?;
    pos += dcid_len;
    let scid_len = usize::from(*datagram.get(pos)?);
    pos += 1;
    let scid = ConnectionId::new(datagram.get(pos..pos + scid_len)?)?;
    pos += scid_len;
    // RFC 9000 section 17.2.5.1: client MUST discard Retry if SCID == ODCID.
    if scid == *odcid {
        return None;
    }
    let tag_start = datagram.len().checked_sub(RETRY_TAG_LEN)?;
    // RFC 9000 section 17.2.5.2: client MUST discard Retry with empty token.
    if tag_start <= pos {
        return None;
    }
    if !verify_retry_integrity_tag(odcid, &datagram[..tag_start], &datagram[tag_start..]) {
        return None;
    }
    Some(RetryPacket {
        unused: first & 0x0f,
        dcid,
        scid,
        token: &datagram[pos..tag_start],
    })
}

/// Builds a stateless Initial packet carrying `CONNECTION_CLOSE` with
/// `INVALID_TOKEN` (`0x0b`) (RFC 9000 sections 8.1.2 and 10.2.3).
///
/// Uses Initial keys derived from `client_dcid` (RFC 9001 section 5.2).
/// `CONNECTION_CLOSE` is not ack-eliciting, so the datagram does not need
/// 1200-byte padding (RFC 9000 section 14.1) and never amplifies.
pub fn invalid_token_close(client_dcid: &ConnectionId, client_scid: &ConnectionId) -> Vec<u8> {
    let keys = crypto::initial_keys(client_dcid.as_slice());
    let mut buf = Vec::with_capacity(96);
    let (length_at, pn_at) =
        packet::write_long_header(&mut buf, Kind::Initial, client_scid, client_dcid, 0, 2);
    let header_end = buf.len();
    frame::write_connection_close(&mut buf, false, code::INVALID_TOKEN, 0, b"invalid token");
    let min_end = pn_at + crypto::MIN_PAYLOAD_WITH_PN;
    if buf.len() < min_end {
        buf.resize(min_end, 0);
    }
    let length = buf.len() - pn_at + crypto::TAG_LEN;
    packet::patch_length(&mut buf, length_at, length);
    crypto::seal(
        &mut buf,
        0,
        pn_at,
        header_end,
        0,
        &*keys.local.packet,
        &*keys.local.header,
    );
    buf
}

struct KeySlot {
    key: LessSafeKey,
    created_at: Instant,
}

/// Stateless Retry token issuer and validator with rotating ephemeral
/// AES-256-GCM keys and a fixed-capacity O(1) anti-replay nonce filter.
pub struct RetryTokens {
    rng: SystemRandom,
    epoch: Instant,
    rotation_interval: Duration,
    max_token_age: Duration,
    current: KeySlot,
    previous: Option<KeySlot>,
    replay: ReplayFilter,
}

impl RetryTokens {
    /// Creates a token state initialized at monotonic instant `now` with
    /// default 30 s key rotation, 30 s token lifetime, and a 16,384-entry
    /// fixed-capacity anti-replay filter.
    pub fn new(now: Instant) -> RetryTokens {
        RetryTokens::with_config(
            now,
            DEFAULT_KEY_ROTATION,
            DEFAULT_MAX_TOKEN_AGE,
            DEFAULT_REPLAY_CAPACITY,
        )
    }

    /// Creates a token state with explicit rotation, lifetime, and replay
    /// capacity settings.
    pub fn with_config(
        now: Instant,
        rotation_interval: Duration,
        max_token_age: Duration,
        replay_capacity: usize,
    ) -> RetryTokens {
        let rng = SystemRandom::new();
        let current = KeySlot {
            key: generate_token_key(&rng),
            created_at: now,
        };
        RetryTokens {
            rng,
            epoch: now,
            rotation_interval,
            max_token_age,
            current,
            previous: None,
            replay: ReplayFilter::new(replay_capacity),
        }
    }

    /// Seals a stateless Retry token binding `remote` (canonical IP and UDP
    /// source port), `odcid`, `retry_scid`, and monotonic timestamp `now`.
    pub fn seal(
        &mut self,
        remote: SocketAddr,
        odcid: &ConnectionId,
        retry_scid: &ConnectionId,
        now: Instant,
    ) -> Vec<u8> {
        self.maybe_rotate(now);
        let mut nonce_bytes = [0u8; TOKEN_NONCE_LEN];
        self.rng
            .fill(&mut nonce_bytes)
            .expect("system randomness for Retry token nonce");

        let issued_ms = u64::try_from(now.saturating_duration_since(self.epoch).as_millis())
            .unwrap_or(u64::MAX);
        let mut plaintext = [0u8; MAX_PLAINTEXT_LEN];
        plaintext[..8].copy_from_slice(&issued_ms.to_be_bytes());
        plaintext[8] = odcid.len() as u8;
        plaintext[9..9 + odcid.len()].copy_from_slice(odcid.as_slice());
        let plain_len = PLAINTEXT_FIXED_LEN + odcid.len();

        let (aad_buf, aad_len) = encode_aad(remote, retry_scid);
        let tag = self
            .current
            .key
            .seal_in_place_separate_tag(
                Nonce::assume_unique_for_key(nonce_bytes),
                Aad::from(&aad_buf[..aad_len]),
                &mut plaintext[..plain_len],
            )
            .expect("AES-256-GCM Retry token seal cannot fail");

        let mut token = Vec::with_capacity(1 + TOKEN_NONCE_LEN + plain_len + TOKEN_TAG_LEN);
        token.push(RETRY_TOKEN_VERSION);
        token.extend_from_slice(&nonce_bytes);
        token.extend_from_slice(&plaintext[..plain_len]);
        token.extend_from_slice(tag.as_ref());
        token
    }

    /// Authenticates, checks freshness, and enforces single-use replay
    /// protection on `token`, returning the bound Original Destination
    /// Connection ID on success.
    pub fn open(
        &mut self,
        token: &[u8],
        remote: SocketAddr,
        retry_scid: &ConnectionId,
        now: Instant,
    ) -> Result<ConnectionId, TokenError> {
        self.maybe_rotate(now);
        if token.len() < MIN_TOKEN_LEN
            || token.len() > MAX_TOKEN_LEN
            || token[0] != RETRY_TOKEN_VERSION
        {
            return Err(TokenError::Invalid);
        }
        let nonce_bytes: [u8; TOKEN_NONCE_LEN] = token[1..1 + TOKEN_NONCE_LEN]
            .try_into()
            .map_err(|_| TokenError::Invalid)?;
        let ct_and_tag = &token[1 + TOKEN_NONCE_LEN..];
        let (aad_buf, aad_len) = encode_aad(remote, retry_scid);
        let aad = &aad_buf[..aad_len];

        let mut scratch = [0u8; MAX_PLAINTEXT_LEN + TOKEN_TAG_LEN];
        let opened_len = open_with_key(
            &self.current.key,
            nonce_bytes,
            aad,
            ct_and_tag,
            &mut scratch,
        )
        .or_else(|| {
            self.previous.as_ref().and_then(|prev| {
                open_with_key(&prev.key, nonce_bytes, aad, ct_and_tag, &mut scratch)
            })
        })
        .ok_or(TokenError::Invalid)?;

        if opened_len < PLAINTEXT_FIXED_LEN {
            return Err(TokenError::Invalid);
        }
        let issued_ms =
            u64::from_be_bytes(scratch[..8].try_into().map_err(|_| TokenError::Invalid)?);
        let odcid_len = usize::from(scratch[8]);
        if odcid_len > MAX_CID_LEN || opened_len != PLAINTEXT_FIXED_LEN + odcid_len {
            return Err(TokenError::Invalid);
        }
        let odcid = ConnectionId::new(&scratch[9..9 + odcid_len]).ok_or(TokenError::Invalid)?;

        // RFC 9000 section 8.1.4: Retry tokens are only valid for a short time.
        let Some(now_ms) = now
            .checked_duration_since(self.epoch)
            .and_then(|d| u64::try_from(d.as_millis()).ok())
        else {
            return Err(TokenError::Expired);
        };
        let Some(age_ms) = now_ms.checked_sub(issued_ms) else {
            return Err(TokenError::Expired);
        };
        let max_age_ms = u64::try_from(self.max_token_age.as_millis()).unwrap_or(u64::MAX);
        if age_ms > max_age_ms {
            return Err(TokenError::Expired);
        }

        // Only record nonces of authentic, unexpired tokens so forged or expired
        // floods cannot evict real entries from the anti-replay filter.
        if !self.replay.check_and_insert(nonce_bytes) {
            return Err(TokenError::Replayed);
        }
        Ok(odcid)
    }

    /// Number of nonces currently tracked by the bounded anti-replay filter.
    pub fn replay_len(&self) -> usize {
        self.replay.len()
    }

    /// Fixed maximum number of nonces held by the anti-replay filter.
    pub fn replay_capacity(&self) -> usize {
        self.replay.capacity()
    }

    fn maybe_rotate(&mut self, now: Instant) {
        let elapsed = now.saturating_duration_since(self.current.created_at);
        if elapsed < self.rotation_interval {
            return;
        }
        let fresh = KeySlot {
            key: generate_token_key(&self.rng),
            created_at: now,
        };
        let old = std::mem::replace(&mut self.current, fresh);
        // If enough time elapsed that no token under `old` can still be valid,
        // drop `old` immediately rather than retaining it as `previous`.
        if elapsed >= self.rotation_interval.saturating_add(self.max_token_age) {
            self.previous = None;
        } else {
            self.previous = Some(old);
        }
    }
}

fn generate_token_key(rng: &SystemRandom) -> LessSafeKey {
    let mut raw = [0u8; 32];
    rng.fill(&mut raw)
        .expect("system randomness for Retry token key");
    let unbound = UnboundKey::new(&AES_256_GCM, &raw).expect("AES-256-GCM key is 32 bytes");
    LessSafeKey::new(unbound)
}

fn open_with_key(
    key: &LessSafeKey,
    nonce_bytes: [u8; TOKEN_NONCE_LEN],
    aad: &[u8],
    ct_and_tag: &[u8],
    scratch: &mut [u8; MAX_PLAINTEXT_LEN + TOKEN_TAG_LEN],
) -> Option<usize> {
    let buf = &mut scratch[..ct_and_tag.len()];
    buf.copy_from_slice(ct_and_tag);
    key.open_in_place(
        Nonce::assume_unique_for_key(nonce_bytes),
        Aad::from(aad),
        buf,
    )
    .ok()
    .map(|plain| plain.len())
}

/// Encodes unambiguous AAD binding token version, canonical client IP
/// (IPv4-mapped IPv6 normalized to IPv4), UDP source port, and `retry_scid`.
///
/// RFC 9000 section 8.1.4: Retry tokens immediately lift the 3x
/// anti-amplification limit, so binding both source IP and port prevents
/// shared-NAT amplification across hosts sharing one public IP.
fn encode_aad(remote: SocketAddr, retry_scid: &ConnectionId) -> ([u8; MAX_AAD_LEN], usize) {
    let mut buf = [0u8; MAX_AAD_LEN];
    let mut pos = 0;
    buf[pos] = RETRY_TOKEN_VERSION;
    pos += 1;
    match remote.ip().to_canonical() {
        IpAddr::V4(v4) => {
            buf[pos] = 4;
            pos += 1;
            buf[pos..pos + 4].copy_from_slice(&v4.octets());
            pos += 4;
        }
        IpAddr::V6(v6) => {
            buf[pos] = 6;
            pos += 1;
            buf[pos..pos + 16].copy_from_slice(&v6.octets());
            pos += 16;
        }
    }
    buf[pos..pos + 2].copy_from_slice(&remote.port().to_be_bytes());
    pos += 2;
    buf[pos] = retry_scid.len() as u8;
    pos += 1;
    buf[pos..pos + retry_scid.len()].copy_from_slice(retry_scid.as_slice());
    pos += retry_scid.len();
    (buf, pos)
}
