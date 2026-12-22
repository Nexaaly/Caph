//! Packet protection (RFC 9001 section 5) and 1-RTT key updates (section
//! 6). rustls derives every key; this module applies them to packets.
//!
//! Sending: build the header (its packet number in the clear), append the
//! payload, then [`seal`] encrypts the payload, appends the tag and masks
//! the header. Receiving: [`unmask`] removes header protection (revealing
//! the packet number length), then [`open`] decrypts. Header protection
//! keys never change; 1-RTT packet keys change on every key update, which
//! [`OneRttKeys`] tracks.

use rustls::{
    Side,
    quic::{HeaderProtectionKey, Keys, PacketKey, PacketKeySet, Secrets, Version},
};

use crate::{buf::WriteBuf, packet::decode_packet_number};

/// Every AEAD usable with QUIC has a 16-byte tag.
pub const TAG_LEN: usize = 16;
/// Section 5.4.2: the header protection sample, taken 4 bytes after the
/// start of the packet number.
const SAMPLE_LEN: usize = 16;
/// The smallest packet number plus payload that leaves a full sample.
pub const MIN_PAYLOAD_WITH_PN: usize = 4 + SAMPLE_LEN - TAG_LEN;

/// Section 5.2: the server's Initial keys, derived from the Destination
/// Connection ID of the client's first Initial.
pub fn initial_keys(client_dcid: &[u8]) -> Keys {
    let suite = rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256
        .tls13()
        .and_then(|suite| suite.quic_suite())
        .expect("TLS_AES_128_GCM_SHA256 supports QUIC");
    suite.keys(client_dcid, Side::Server, Version::V1)
}

/// Protects the packet that starts at `start` in `buf` and runs to its end:
/// encrypts `buf[header_end..]` with `buf[start..header_end]` as associated
/// data, appends the tag, then masks the first byte and the packet number
/// at `pn_at..header_end` (section 5.4.1). The caller has made the packet
/// number plus payload at least [`MIN_PAYLOAD_WITH_PN`] bytes.
pub fn seal(
    buf: &mut Vec<u8>,
    start: usize,
    pn_at: usize,
    header_end: usize,
    pn: u64,
    packet: &dyn PacketKey,
    header: &dyn HeaderProtectionKey,
) {
    seal_to(buf, start, pn_at, header_end, pn, packet, header);
}

pub(crate) fn seal_to(
    buf: &mut impl WriteBuf,
    start: usize,
    pn_at: usize,
    header_end: usize,
    pn: u64,
    packet: &dyn PacketKey,
    header: &dyn HeaderProtectionKey,
) {
    debug_assert!(buf.len() - pn_at >= MIN_PAYLOAD_WITH_PN);
    let tag = {
        let slice = buf.as_mut_slice();
        let (head, payload) = slice.split_at_mut(header_end);
        packet
            .encrypt_in_place(pn, &head[start..], payload)
            .expect("QUIC payloads are within AEAD limits")
    };
    buf.extend_from_slice(tag.as_ref());
    let slice = buf.as_mut_slice();
    let sample: [u8; SAMPLE_LEN] = slice[pn_at + 4..pn_at + 4 + SAMPLE_LEN]
        .try_into()
        .expect("sample");
    let (first, rest) = slice[start..].split_first_mut().expect("header");
    header
        .encrypt_in_place(
            &sample,
            first,
            &mut rest[pn_at - start - 1..header_end - start - 1],
        )
        .expect("sample and packet number have valid lengths");
}

/// A packet whose header protection is removed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Unmasked {
    /// The unprotected first byte.
    pub first: u8,
    pub pn: u64,
    /// Where the payload starts (after the packet number).
    pub header_end: usize,
}

impl Unmasked {
    /// Short headers only (section 17.3.1).
    pub fn key_phase(&self) -> bool {
        self.first & 0x04 != 0
    }

    /// Section 17.2 and 17.3.1: the reserved bits must be zero, checked only
    /// after the packet authenticates.
    pub fn reserved_bits_clear(&self) -> bool {
        let reserved = if self.first & 0x80 != 0 { 0x0c } else { 0x18 };
        self.first & reserved == 0
    }
}

/// Removes header protection from one packet (`packet` starts at its first
/// byte and ends where it ends). `None` if the packet is too short to
/// sample, which section 5.4.2 says to discard.
pub fn unmask(
    packet: &mut [u8],
    pn_offset: usize,
    largest: Option<u64>,
    header: &dyn HeaderProtectionKey,
) -> Option<Unmasked> {
    let sample: [u8; SAMPLE_LEN] = packet
        .get(pn_offset + 4..pn_offset + 4 + SAMPLE_LEN)?
        .try_into()
        .ok()?;
    let (first, rest) = packet.split_first_mut()?;
    // The sample check above guarantees four packet number bytes; rustls
    // unmasks only as many as the unmasked length bits say.
    header
        .decrypt_in_place(&sample, first, &mut rest[pn_offset - 1..pn_offset + 3])
        .ok()?;
    let first = packet[0];
    let pn_len = usize::from(first & 0x03) + 1;
    let truncated = packet[pn_offset..pn_offset + pn_len]
        .iter()
        .fold(0u64, |n, &b| n << 8 | u64::from(b));
    Some(Unmasked {
        first,
        pn: decode_packet_number(largest, truncated, 8 * pn_len as u32),
        header_end: pn_offset + pn_len,
    })
}

/// Decrypts an unmasked packet in place. Returns the plaintext length,
/// which starts at `unmasked.header_end`; `None` if it does not
/// authenticate.
pub fn open(packet: &mut [u8], unmasked: &Unmasked, key: &dyn PacketKey) -> Option<usize> {
    let (head, payload) = packet.split_at_mut(unmasked.header_end);
    key.decrypt_in_place(unmasked.pn, head, payload)
        .ok()
        .map(<[u8]>::len)
}

/// Which 1-RTT receive key opened a packet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Opened {
    Current,
    /// The previous phase's key, for a reordered packet.
    Previous,
    /// The next phase's key: the peer updated keys, and so have we.
    Updated,
}

/// 1-RTT keys with key updates (RFC 9001 section 6). We keep the current
/// keys, the next ones (so answering an update leaks no timing, section
/// 6.3), and for a while the previous receive key (section 6.5).
pub struct OneRttKeys {
    header_local: Box<dyn HeaderProtectionKey>,
    header_remote: Box<dyn HeaderProtectionKey>,
    /// The Key Phase bit of `local` and `remote`.
    phase: bool,
    local: Box<dyn PacketKey>,
    remote: Box<dyn PacketKey>,
    next: PacketKeySet,
    secrets: Secrets,
    previous: Option<Box<dyn PacketKey>>,
    /// The lowest packet number received in the current phase.
    phase_start: Option<u64>,
    /// The first packet number we sent in the current phase.
    first_sent: Option<u64>,
    /// Packets sealed with `local` (section 6.6 confidentiality limit).
    sealed: u64,
}

impl OneRttKeys {
    /// From rustls's `KeyChange::OneRtt { keys, next }`.
    pub fn new(keys: Keys, mut secrets: Secrets) -> OneRttKeys {
        let next = secrets.next_packet_keys();
        OneRttKeys {
            header_local: keys.local.header,
            header_remote: keys.remote.header,
            phase: false,
            local: keys.local.packet,
            remote: keys.remote.packet,
            next,
            secrets,
            previous: None,
            phase_start: None,
            first_sent: None,
            sealed: 0,
        }
    }

    /// The Key Phase bit for packets we send now.
    pub fn phase(&self) -> bool {
        self.phase
    }

    pub fn header_remote(&self) -> &dyn HeaderProtectionKey {
        &*self.header_remote
    }

    /// Seals a 1-RTT packet whose header carries [`OneRttKeys::phase`].
    pub fn seal(
        &mut self,
        buf: &mut Vec<u8>,
        start: usize,
        pn_at: usize,
        header_end: usize,
        pn: u64,
    ) {
        self.seal_to(buf, start, pn_at, header_end, pn);
    }

    pub(crate) fn seal_to(
        &mut self,
        buf: &mut impl WriteBuf,
        start: usize,
        pn_at: usize,
        header_end: usize,
        pn: u64,
    ) {
        seal_to(
            buf,
            start,
            pn_at,
            header_end,
            pn,
            &*self.local,
            &*self.header_local,
        );
        self.sealed += 1;
        self.first_sent.get_or_insert(pn);
    }

    /// Opens an unmasked 1-RTT packet, choosing the key by Key Phase and
    /// packet number (section 6.5), and completes a peer's key update.
    pub fn open(&mut self, packet: &mut [u8], unmasked: &Unmasked) -> Option<(usize, Opened)> {
        if unmasked.key_phase() == self.phase {
            let len = open(packet, unmasked, &*self.remote)?;
            self.phase_start = Some(self.phase_start.map_or(unmasked.pn, |s| s.min(unmasked.pn)));
            return Some((len, Opened::Current));
        }
        let older = self.phase_start.is_none_or(|start| unmasked.pn < start);
        if older {
            // RFC 9001 section 6.1: a packet numbered below the current phase's
            // start (or before any packet of the current phase arrived) may only
            // belong to the previous phase, never trigger a new key update.
            let previous = self.previous.as_ref()?;
            return open(packet, unmasked, &**previous).map(|len| (len, Opened::Previous));
        }
        let len = open(packet, unmasked, &*self.next.remote)?;
        // Section 6.2: the peer updated; update our send keys too.
        self.rotate();
        self.phase_start = Some(unmasked.pn);
        Some((len, Opened::Updated))
    }

    fn rotate(&mut self) {
        let next = std::mem::replace(&mut self.next, self.secrets.next_packet_keys());
        self.previous = Some(std::mem::replace(&mut self.remote, next.remote));
        self.local = next.local;
        self.phase = !self.phase;
        self.phase_start = None;
        self.first_sent = None;
        self.sealed = 0;
    }

    /// Section 6.5: drop the previous receive key about three PTOs after
    /// an update.
    pub fn discard_previous(&mut self) {
        self.previous = None;
    }

    /// Section 6.6: packets sealed with the current key are nearing the
    /// confidentiality limit, so a key update is due.
    pub fn update_due(&self) -> bool {
        self.sealed >= self.local.confidentiality_limit().saturating_sub(1 << 16)
    }

    /// Section 6.6: the limit is reached; the connection must close.
    pub fn exhausted(&self) -> bool {
        self.sealed >= self.local.confidentiality_limit()
    }

    /// Section 6.1: starts a key update, allowed once the handshake is
    /// confirmed and the peer acknowledged a packet of the current phase.
    /// Returns whether it did.
    pub fn initiate_update(&mut self, largest_acked: Option<u64>) -> bool {
        let acked_this_phase = matches!((self.first_sent, largest_acked), (Some(first), Some(acked)) if acked >= first);
        if !acked_this_phase || self.previous.is_some() {
            return false;
        }
        self.rotate();
        true
    }
}

#[cfg(test)]
mod tests {
    use rustls::crypto::cipher::{AeadKey, Iv};

    use super::*;
    use crate::packet::{self, ConnectionId, Kind, Parsed};

    fn hex(s: &str) -> Vec<u8> {
        let s: String = s.split_whitespace().collect();
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    const CLIENT_DCID: &str = "8394c8f03e515708";

    /// RFC 9001 Appendix A.2, the protected client Initial.
    const CLIENT_INITIAL: &str = "
        c000000001088394c8f03e5157080000 449e7b9aec34d1b1c98dd7689fb8ec11
        d242b123dc9bd8bab936b47d92ec356c 0bab7df5976d27cd449f63300099f399
        1c260ec4c60d17b31f8429157bb35a12 82a643a8d2262cad67500cadb8e7378c
        8eb7539ec4d4905fed1bee1fc8aafba1 7c750e2c7ace01e6005f80fcb7df6212
        30c83711b39343fa028cea7f7fb5ff89 eac2308249a02252155e2347b63d58c5
        457afd84d05dfffdb20392844ae81215 4682e9cf012f9021a6f0be17ddd0c208
        4dce25ff9b06cde535d0f920a2db1bf3 62c23e596d11a4f5a6cf3948838a3aec
        4e15daf8500a6ef69ec4e3feb6b1d98e 610ac8b7ec3faf6ad760b7bad1db4ba3
        485e8a94dc250ae3fdb41ed15fb6a8e5 eba0fc3dd60bc8e30c5c4287e53805db
        059ae0648db2f64264ed5e39be2e20d8 2df566da8dd5998ccabdae053060ae6c
        7b4378e846d29f37ed7b4ea9ec5d82e7 961b7f25a9323851f681d582363aa5f8
        9937f5a67258bf63ad6f1a0b1d96dbd4 faddfcefc5266ba6611722395c906556
        be52afe3f565636ad1b17d508b73d874 3eeb524be22b3dcbc2c7468d54119c74
        68449a13d8e3b95811a198f3491de3e7 fe942b330407abf82a4ed7c1b311663a
        c69890f4157015853d91e923037c227a 33cdd5ec281ca3f79c44546b9d90ca00
        f064c99e3dd97911d39fe9c5d0b23a22 9a234cb36186c4819e8b9c5927726632
        291d6a418211cc2962e20fe47feb3edf 330f2c603a9d48c0fcb5699dbfe58964
        25c5bac4aee82e57a85aaf4e2513e4f0 5796b07ba2ee47d80506f8d2c25e50fd
        14de71e6c418559302f939b0e1abd576 f279c4b2e0feb85c1f28ff18f58891ff
        ef132eef2fa09346aee33c28eb130ff2 8f5b766953334113211996d20011a198
        e3fc433f9f2541010ae17c1bf202580f 6047472fb36857fe843b19f5984009dd
        c324044e847a4f4a0ab34f719595de37 252d6235365e9b84392b061085349d73
        203a4a13e96f5432ec0fd4a1ee65accd d5e3904df54c1da510b0ff20dcc0c77f
        cb2c0e0eb605cb0504db87632cf3d8b4 dae6e705769d1de354270123cb11450e
        fc60ac47683d7b8d0f811365565fd98c 4c8eb936bcab8d069fc33bd801b03ade
        a2e1fbc5aa463d08ca19896d2bf59a07 1b851e6c239052172f296bfb5e724047
        90a2181014f3b94a4e97d117b4381303 68cc39dbb2d198065ae3986547926cd2
        162f40a29f0c3c8745c0f50fba3852e5 66d44575c29d39a03f0cda721984b6f4
        40591f355e12d439ff150aab7613499d bd49adabc8676eef023b15b65bfc5ca0
        6948109f23f350db82123535eb8a7433 bdabcb909271a6ecbcb58b936a88cd4e
        8f2e6ff5800175f113253d8fa9ca8885 c2f552e657dc603f252e1a8e308f76f0
        be79e2fb8f5d5fbbe2e30ecadd220723 c8c0aea8078cdfcb3868263ff8f09400
        54da48781893a7e49ad5aff4af300cd8 04a6b6279ab3ff3afb64491c85194aab
        760d58a606654f9f4400e8b38591356f bf6425aca26dc85244259ff2b19c41b9
        f96f3ca9ec1dde434da7d2d392b905dd f3d1f9af93d1af5950bd493f5aa731b4
        056df31bd267b6b90a079831aaf579be 0a39013137aac6d404f518cfd4684064
        7e78bfe706ca4cf5e9c5453e9f7cfd2b 8b4c8d169a44e55c88d4a9a7f9474241
        e221af44860018ab0856972e194cd934";

    #[test]
    fn opens_the_rfc_9001_client_initial() {
        let keys = initial_keys(&hex(CLIENT_DCID));
        let mut packet = hex(CLIENT_INITIAL);
        let Some(Parsed::Packet(header)) = packet::parse(&packet, 8) else {
            panic!("parse");
        };
        assert_eq!((header.kind, header.end), (Kind::Initial, packet.len()));
        let pn_offset = header.pn_offset;
        let unmasked = unmask(&mut packet, pn_offset, None, &*keys.remote.header).unwrap();
        assert_eq!((unmasked.first, unmasked.pn), (0xc3, 2));
        assert_eq!(
            &packet[..unmasked.header_end],
            &hex("c300000001088394c8f03e5157080000449e00000002")[..]
        );
        let len = open(&mut packet, &unmasked, &*keys.remote.packet).unwrap();
        assert_eq!(len, 1162);
        let payload = &packet[unmasked.header_end..unmasked.header_end + len];
        assert_eq!(&payload[..8], &hex("060040f1010000ed")[..]);
        assert!(unmasked.reserved_bits_clear());
    }

    #[test]
    fn seals_the_rfc_9001_server_initial_byte_for_byte() {
        let keys = initial_keys(&hex(CLIENT_DCID));
        let scid = ConnectionId::new(&hex("f067a5502a4262b5")).unwrap();
        let payload = hex(
            "02000000000600405a020000560303ee fce7f7b37ba1d1632e96677825ddf739
             88cfc79825df566dc5430b9a045a1200 130100002e00330024001d00209d3c94
             0d89690b84d08a60993c144eca684d10 81287c834d5311bcf32bb9da1a002b00
             020304",
        );
        let mut buf = Vec::new();
        let (length_at, pn_at) = packet::write_long_header(
            &mut buf,
            Kind::Initial,
            &ConnectionId::default(),
            &scid,
            1,
            2,
        );
        let header_end = buf.len();
        packet::patch_length(&mut buf, length_at, 2 + payload.len() + TAG_LEN);
        assert_eq!(buf, hex("c1000000010008f067a5502a4262b50040750001"));
        buf.extend_from_slice(&payload);
        seal(
            &mut buf,
            0,
            pn_at,
            header_end,
            1,
            &*keys.local.packet,
            &*keys.local.header,
        );
        let expected = hex(
            "cf000000010008f067a5502a4262b500 4075c0d95a482cd0991cd25b0aac406a
             5816b6394100f37a1c69797554780bb3 8cc5a99f5ede4cf73c3ec2493a1839b3
             dbcba3f6ea46c5b7684df3548e7ddeb9 c3bf9c73cc3f3bded74b562bfb19fb84
             022f8ef4cdd93795d77d06edbb7aaf2f 58891850abbdca3d20398c276456cbc4
             2158407dd074ee",
        );
        assert_eq!(buf, expected);
    }

    #[test]
    fn seals_the_rfc_9001_chacha20_short_header() {
        let suite = rustls::crypto::aws_lc_rs::cipher_suite::TLS13_CHACHA20_POLY1305_SHA256
            .tls13()
            .and_then(|s| s.quic_suite())
            .unwrap();
        let key: [u8; 32] = hex("c6d98ff3441c3fe1b2182094f69caa2ed4b716b65488960a7a984979fb23e1c8")
            .try_into()
            .unwrap();
        let hp: [u8; 32] = hex("25a282b9e82f06f21f488917a4fc8f1b73573685608597d0efcb076b0ab7a7a4")
            .try_into()
            .unwrap();
        let iv: [u8; 12] = hex("e0459b3474bdd0e44a41c144").try_into().unwrap();
        let packet_key = suite.quic.packet_key(AeadKey::from(key), Iv::new(iv));
        let header_key = suite.quic.header_protection_key(AeadKey::from(hp));
        let pn = 654_360_564;
        let mut buf = Vec::new();
        let pn_at =
            packet::write_short_header(&mut buf, &ConnectionId::default(), false, false, pn, 3);
        assert_eq!(buf, hex("4200bff4"));
        let header_end = buf.len();
        buf.push(0x01); // PING
        seal(
            &mut buf,
            0,
            pn_at,
            header_end,
            pn,
            &*packet_key,
            &*header_key,
        );
        assert_eq!(buf, hex("4cfe4189655e5cd55c41f69080575d7999c25a5bfb"));

        // And back: the largest received near the packet decodes its number.
        let unmasked = unmask(&mut buf, 1, Some(pn - 1), &*header_key).unwrap();
        assert_eq!((unmasked.pn, unmasked.header_end), (pn, 4));
        assert_eq!(open(&mut buf, &unmasked, &*packet_key), Some(1));
        assert_eq!(buf[4], 0x01);
    }

    #[test]
    fn tampered_and_short_packets_fail() {
        let keys = initial_keys(&hex(CLIENT_DCID));
        let mut packet = hex(CLIENT_INITIAL);
        let last = packet.len() - 1;
        packet[last] ^= 1;
        let unmasked = unmask(&mut packet, 23, None, &*keys.remote.header).unwrap();
        assert_eq!(open(&mut packet, &unmasked, &*keys.remote.packet), None);
        let mut short = hex(CLIENT_INITIAL);
        short.truncate(23 + 19);
        assert!(
            unmask(&mut short, 23, None, &*keys.remote.header).is_none(),
            "no full sample"
        );
    }
}
