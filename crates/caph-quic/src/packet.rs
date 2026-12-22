//! QUIC packet headers (RFC 9000 section 17): parsing up to the protected
//! packet number, writing our own headers, packet number truncation and
//! recovery (section 17.1 and Appendix A), and Version Negotiation.
//!
//! Parsing stops at the Packet Number field: its length is only known once
//! header protection is removed (RFC 9001 section 5.4), which `crypto.rs`
//! does. The first-byte bits parsed here are therefore the unprotected ones
//! (form, fixed bit, long packet type).

use crate::{
    buf::WriteBuf,
    varint::{self, Reader},
};

/// QUIC version 1 (RFC 9000).
pub const VERSION_1: u32 = 0x0000_0001;
/// Section 17.2: version 1 connection IDs are at most 20 bytes.
pub const MAX_CID_LEN: usize = 20;

/// A connection ID of up to 20 bytes, stored inline.
#[derive(Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct ConnectionId {
    len: u8,
    bytes: [u8; MAX_CID_LEN],
}

impl ConnectionId {
    pub fn new(bytes: &[u8]) -> Option<ConnectionId> {
        if bytes.len() > MAX_CID_LEN {
            return None;
        }
        let mut id = ConnectionId {
            len: bytes.len() as u8,
            bytes: [0; MAX_CID_LEN],
        };
        id.bytes[..bytes.len()].copy_from_slice(bytes);
        Some(id)
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.bytes[..usize::from(self.len)]
    }

    pub fn len(&self) -> usize {
        usize::from(self.len)
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
}

impl std::fmt::Debug for ConnectionId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        for b in self.as_slice() {
            write!(f, "{b:02x}")?;
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Initial,
    ZeroRtt,
    Handshake,
    Retry,
    /// Short header (section 17.3.1).
    OneRtt,
}

impl Kind {
    fn long_type(self) -> u8 {
        match self {
            Kind::Initial => 0,
            Kind::ZeroRtt => 1,
            Kind::Handshake => 2,
            Kind::Retry => 3,
            Kind::OneRtt => unreachable!("short header"),
        }
    }
}

/// A packet's header up to the protected packet number.
#[derive(Debug)]
pub struct Header<'a> {
    pub kind: Kind,
    pub version: u32,
    pub dcid: ConnectionId,
    pub scid: ConnectionId,
    /// Initial packets only: the address validation token.
    pub token: &'a [u8],
    /// Where the (protected) Packet Number field starts.
    pub pn_offset: usize,
    /// Where this packet ends; a coalesced packet may follow (section 12.2).
    pub end: usize,
}

pub enum Parsed<'a> {
    Packet(Header<'a>),
    /// A long header in a version we do not speak: answer with Version
    /// Negotiation, echoing both connection IDs (section 17.2.1).
    UnsupportedVersion {
        dcid: &'a [u8],
        scid: &'a [u8],
    },
}

/// Parses the packet at the start of `datagram`. `short_dcid_len` is the
/// length of the connection IDs we issue, which short headers do not state.
/// `None` means drop the rest of the datagram.
pub fn parse(datagram: &[u8], short_dcid_len: usize) -> Option<Parsed<'_>> {
    let first = *datagram.first()?;
    if first & 0x80 == 0 {
        // Section 17.3.1: fixed bit 1, then the connection ID we chose.
        if first & 0x40 == 0 {
            return None;
        }
        let dcid = ConnectionId::new(datagram.get(1..1 + short_dcid_len)?)?;
        return Some(Parsed::Packet(Header {
            kind: Kind::OneRtt,
            version: 0,
            dcid,
            scid: ConnectionId::default(),
            token: &[],
            pn_offset: 1 + short_dcid_len,
            end: datagram.len(),
        }));
    }
    let mut r = Reader::new(datagram);
    r.u8()?;
    let version = r.u32()?;
    // Invariants (RFC 8999): connection IDs of up to 255 bytes, so a
    // Version Negotiation can echo those of any version.
    let dcid = r.prefixed_u8()?;
    let scid = r.prefixed_u8()?;
    if version != VERSION_1 {
        // Version 0 would be a Version Negotiation packet; servers ignore those.
        return (version != 0).then_some(Parsed::UnsupportedVersion { dcid, scid });
    }
    if first & 0x40 == 0 {
        return None;
    }
    let dcid = ConnectionId::new(dcid)?;
    let scid = ConnectionId::new(scid)?;
    let kind = match (first >> 4) & 0x3 {
        0 => Kind::Initial,
        1 => Kind::ZeroRtt,
        2 => Kind::Handshake,
        _ => Kind::Retry,
    };
    if kind == Kind::Retry {
        // Only servers send Retry.
        return None;
    }
    let token = if kind == Kind::Initial {
        r.prefixed()?
    } else {
        &[]
    };
    let length = usize::try_from(r.varint()?).ok()?;
    let pn_offset = r.position();
    let end = pn_offset.checked_add(length)?;
    if end > datagram.len() {
        return None;
    }
    Some(Parsed::Packet(Header {
        kind,
        version,
        dcid,
        scid,
        token,
        pn_offset,
        end,
    }))
}

impl<'a> Reader<'a> {
    /// An 8-bit length, then that many bytes (connection IDs).
    fn prefixed_u8(&mut self) -> Option<&'a [u8]> {
        let len = usize::from(self.u8()?);
        self.bytes(len)
    }
}

/// Section 17.1 and Appendix A.3: the full packet number closest to the
/// next expected one, given the `bits` that were sent.
pub fn decode_packet_number(largest: Option<u64>, truncated: u64, bits: u32) -> u64 {
    let expected = largest.map_or(0, |l| l + 1);
    let window = 1u64 << bits;
    let half = window / 2;
    let mask = window - 1;
    let candidate = (expected & !mask) | truncated;
    if candidate + half <= expected && candidate < (1 << 62) - window {
        candidate + window
    } else if candidate > expected + half && candidate >= window {
        candidate - window
    } else {
        candidate
    }
}

/// Appendix A.2: bytes needed for `full` so the peer decodes it, given the
/// largest number it acknowledged. Always at least 2, which leaves room for
/// the header protection sample in tiny packets.
pub fn packet_number_len(full: u64, largest_acked: Option<u64>) -> usize {
    let unacked = match largest_acked {
        Some(acked) => full.saturating_sub(acked),
        None => full + 1,
    };
    // More than twice the range: bits = floor(log2(unacked)) + 2.
    let bits = 64 - unacked.leading_zeros() + 1;
    (bits as usize).div_ceil(8).clamp(2, 4)
}

/// Writes a long header through the Length field (2 bytes, patched by
/// [`patch_length`]) and the packet number. Returns the offsets of the
/// Length field and of the packet number.
pub fn write_long_header(
    out: &mut Vec<u8>,
    kind: Kind,
    dcid: &ConnectionId,
    scid: &ConnectionId,
    pn: u64,
    pn_len: usize,
) -> (usize, usize) {
    write_long_header_to(out, kind, dcid, scid, pn, pn_len)
}

pub(crate) fn write_long_header_to(
    out: &mut impl WriteBuf,
    kind: Kind,
    dcid: &ConnectionId,
    scid: &ConnectionId,
    pn: u64,
    pn_len: usize,
) -> (usize, usize) {
    out.push(0xc0 | kind.long_type() << 4 | (pn_len as u8 - 1));
    out.extend_from_slice(&VERSION_1.to_be_bytes());
    out.push(dcid.len() as u8);
    out.extend_from_slice(dcid.as_slice());
    out.push(scid.len() as u8);
    out.extend_from_slice(scid.as_slice());
    if kind == Kind::Initial {
        // Section 17.2.2: servers never send a token.
        varint::write_to(out, 0);
    }
    let length_at = out.len();
    out.extend_from_slice(&[0, 0]);
    let pn_at = out.len();
    out.extend_from_slice(&pn.to_be_bytes()[8 - pn_len..]);
    (length_at, pn_at)
}

/// Fills in a long header's Length: packet number plus payload plus tag.
pub fn patch_length(out: &mut [u8], length_at: usize, length: usize) {
    debug_assert!(length < 16_384);
    varint::write_fixed(&mut out[length_at..], length as u64, 2);
}

/// Writes a short header; returns the offset of the packet number.
pub fn write_short_header(
    out: &mut Vec<u8>,
    dcid: &ConnectionId,
    spin: bool,
    key_phase: bool,
    pn: u64,
    pn_len: usize,
) -> usize {
    write_short_header_to(out, dcid, spin, key_phase, pn, pn_len)
}

#[inline]
pub(crate) fn write_short_header_to(
    out: &mut impl WriteBuf,
    dcid: &ConnectionId,
    spin: bool,
    key_phase: bool,
    pn: u64,
    pn_len: usize,
) -> usize {
    out.push(0x40 | u8::from(spin) << 5 | u8::from(key_phase) << 2 | (pn_len as u8 - 1));
    out.extend_from_slice(dcid.as_slice());
    let pn_at = out.len();
    out.extend_from_slice(&pn.to_be_bytes()[8 - pn_len..]);
    pn_at
}

/// Section 17.2.1: a Version Negotiation packet listing `versions`.
pub fn version_negotiation(
    out: &mut Vec<u8>,
    dcid: &[u8],
    scid: &[u8],
    versions: &[u32],
    unused: u8,
) {
    // The 0x40 bit makes it look like QUIC to demultiplexers (RFC 7983).
    out.push(0x80 | 0x40 | (unused & 0x3f));
    out.extend_from_slice(&0u32.to_be_bytes());
    out.push(dcid.len() as u8);
    out.extend_from_slice(dcid);
    out.push(scid.len() as u8);
    out.extend_from_slice(scid);
    for version in versions {
        out.extend_from_slice(&version.to_be_bytes());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packet_numbers_decode_like_appendix_a3() {
        assert_eq!(
            decode_packet_number(Some(0xa82f_30ea), 0x9b32, 16),
            0xa82f_9b32
        );
        assert_eq!(decode_packet_number(None, 0, 8), 0);
        assert_eq!(
            decode_packet_number(Some(0xff), 0x00, 8),
            0x100,
            "wraps forward"
        );
        assert_eq!(
            decode_packet_number(Some(0x100), 0xff, 8),
            0xff,
            "a late packet"
        );
    }

    #[test]
    fn packet_number_lengths_follow_appendix_a2() {
        assert_eq!(packet_number_len(0xac_5c02, Some(0xab_e8b3)), 2);
        assert_eq!(packet_number_len(0xac_e8fe, Some(0xab_e8b3)), 3);
        assert_eq!(packet_number_len(0, None), 2);
        assert_eq!(packet_number_len(1 << 30, None), 4);
    }

    #[test]
    fn long_headers_round_trip() {
        let dcid = ConnectionId::new(&[1; 8]).unwrap();
        let scid = ConnectionId::new(&[2; 5]).unwrap();
        let mut out = Vec::new();
        let (length_at, pn_at) = write_long_header(&mut out, Kind::Handshake, &dcid, &scid, 7, 2);
        out.extend_from_slice(&[0; 20]);
        let length = out.len() - pn_at;
        patch_length(&mut out, length_at, length);
        out.extend_from_slice(b"coalesced next packet");
        let Some(Parsed::Packet(header)) = parse(&out, 8) else {
            panic!("parse");
        };
        assert_eq!(header.kind, Kind::Handshake);
        assert_eq!((header.dcid, header.scid), (dcid, scid));
        assert_eq!(header.pn_offset, pn_at);
        assert_eq!(header.end, pn_at + 22);
    }

    #[test]
    fn short_headers_and_bad_packets() {
        let dcid = ConnectionId::new(&[9; 8]).unwrap();
        let mut out = Vec::new();
        let pn_at = write_short_header(&mut out, &dcid, false, true, 300, 2);
        out.extend_from_slice(&[0; 20]);
        let Some(Parsed::Packet(header)) = parse(&out, 8) else {
            panic!("parse");
        };
        assert_eq!(
            (header.kind, header.dcid, header.pn_offset),
            (Kind::OneRtt, dcid, pn_at)
        );
        out[0] &= !0x40;
        assert!(parse(&out, 8).is_none(), "fixed bit clear");
        // A long header claiming more bytes than the datagram holds.
        let mut long = Vec::new();
        let (length_at, _) = write_long_header(&mut long, Kind::Initial, &dcid, &dcid, 0, 2);
        patch_length(&mut long, length_at, 500);
        assert!(parse(&long, 8).is_none());
    }

    #[test]
    fn unknown_versions_get_version_negotiation() {
        let mut packet = vec![0xc0];
        packet.extend_from_slice(&0x1a2a_3a4au32.to_be_bytes());
        packet.push(30);
        packet.extend_from_slice(&[7; 30]);
        packet.push(3);
        packet.extend_from_slice(&[8; 3]);
        let Some(Parsed::UnsupportedVersion { dcid, scid }) = parse(&packet, 8) else {
            panic!("expected version negotiation");
        };
        assert_eq!(
            (dcid.len(), scid.len()),
            (30, 3),
            "long connection IDs are read"
        );
        let mut vn = Vec::new();
        version_negotiation(&mut vn, scid, dcid, &[VERSION_1], 0);
        assert_eq!(&vn[1..5], &[0, 0, 0, 0]);
        assert_eq!(&vn[vn.len() - 4..], &VERSION_1.to_be_bytes());
    }
}
