//! Transport parameters (RFC 9000 sections 7.4 and 18): what each side
//! declares in the TLS handshake. We parse the client's and encode ours.
//!
//! Parsing validates every rule section 18.2 states: value ranges, integer
//! parameters that are exactly one varint, no server-only parameters from a
//! client, no duplicates, and a required initial_source_connection_id
//! (section 7.3). Unknown parameters, including the reserved `31 * N + 27`
//! ones, are ignored.

use crate::{
    error::{TransportError, code},
    packet::ConnectionId,
    varint::{self, Reader},
};

mod id {
    pub const ORIGINAL_DESTINATION_CONNECTION_ID: u64 = 0x00;
    pub const MAX_IDLE_TIMEOUT: u64 = 0x01;
    pub const STATELESS_RESET_TOKEN: u64 = 0x02;
    pub const MAX_UDP_PAYLOAD_SIZE: u64 = 0x03;
    pub const INITIAL_MAX_DATA: u64 = 0x04;
    pub const INITIAL_MAX_STREAM_DATA_BIDI_LOCAL: u64 = 0x05;
    pub const INITIAL_MAX_STREAM_DATA_BIDI_REMOTE: u64 = 0x06;
    pub const INITIAL_MAX_STREAM_DATA_UNI: u64 = 0x07;
    pub const INITIAL_MAX_STREAMS_BIDI: u64 = 0x08;
    pub const INITIAL_MAX_STREAMS_UNI: u64 = 0x09;
    pub const ACK_DELAY_EXPONENT: u64 = 0x0a;
    pub const MAX_ACK_DELAY: u64 = 0x0b;
    pub const DISABLE_ACTIVE_MIGRATION: u64 = 0x0c;
    pub const PREFERRED_ADDRESS: u64 = 0x0d;
    pub const ACTIVE_CONNECTION_ID_LIMIT: u64 = 0x0e;
    pub const INITIAL_SOURCE_CONNECTION_ID: u64 = 0x0f;
    pub const RETRY_SOURCE_CONNECTION_ID: u64 = 0x10;
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TransportParams {
    /// Server only: the DCID of the client's first Initial.
    pub original_destination_connection_id: Option<ConnectionId>,
    /// Milliseconds; 0 disables.
    pub max_idle_timeout: u64,
    /// Server only.
    pub stateless_reset_token: Option<[u8; 16]>,
    pub max_udp_payload_size: u64,
    pub initial_max_data: u64,
    pub initial_max_stream_data_bidi_local: u64,
    pub initial_max_stream_data_bidi_remote: u64,
    pub initial_max_stream_data_uni: u64,
    pub initial_max_streams_bidi: u64,
    pub initial_max_streams_uni: u64,
    pub ack_delay_exponent: u64,
    /// Milliseconds.
    pub max_ack_delay: u64,
    pub disable_active_migration: bool,
    pub active_connection_id_limit: u64,
    pub initial_source_connection_id: Option<ConnectionId>,
    /// Server only, after a Retry.
    pub retry_source_connection_id: Option<ConnectionId>,
}

impl Default for TransportParams {
    /// The values an absent parameter stands for (section 18.2).
    fn default() -> TransportParams {
        TransportParams {
            original_destination_connection_id: None,
            max_idle_timeout: 0,
            stateless_reset_token: None,
            max_udp_payload_size: 65_527,
            initial_max_data: 0,
            initial_max_stream_data_bidi_local: 0,
            initial_max_stream_data_bidi_remote: 0,
            initial_max_stream_data_uni: 0,
            initial_max_streams_bidi: 0,
            initial_max_streams_uni: 0,
            ack_delay_exponent: 3,
            max_ack_delay: 25,
            disable_active_migration: false,
            active_connection_id_limit: 2,
            initial_source_connection_id: None,
            retry_source_connection_id: None,
        }
    }
}

fn invalid(reason: &'static str) -> TransportError {
    TransportError::new(code::TRANSPORT_PARAMETER_ERROR, reason)
}

impl TransportParams {
    /// Parses a client's parameters.
    pub fn parse_client(input: &[u8]) -> Result<TransportParams, TransportError> {
        let mut params = TransportParams::default();
        let mut seen_known = 0u32;
        let mut seen_unknown = Vec::new();
        let mut r = Reader::new(input);
        while !r.is_empty() {
            let id = r.varint().ok_or(invalid("truncated parameter id"))?;
            let value = r.prefixed().ok_or(invalid("truncated parameter"))?;
            if id > id::RETRY_SOURCE_CONNECTION_ID {
                seen_unknown.push(id);
                continue;
            }
            if seen_known & 1 << id != 0 {
                return Err(invalid("duplicate transport parameter"));
            }
            seen_known |= 1 << id;
            let int = || {
                let (v, used) = varint::read(value).ok_or(invalid("bad integer parameter"))?;
                if used == value.len() {
                    Ok(v)
                } else {
                    Err(invalid("bad integer parameter"))
                }
            };
            let cid = || ConnectionId::new(value).ok_or(invalid("connection ID too long"));
            match id {
                id::ORIGINAL_DESTINATION_CONNECTION_ID
                | id::STATELESS_RESET_TOKEN
                | id::PREFERRED_ADDRESS
                | id::RETRY_SOURCE_CONNECTION_ID => {
                    return Err(invalid("server-only transport parameter from a client"));
                }
                id::MAX_IDLE_TIMEOUT => params.max_idle_timeout = int()?,
                id::MAX_UDP_PAYLOAD_SIZE => {
                    params.max_udp_payload_size = int()?;
                    if params.max_udp_payload_size < 1200 {
                        return Err(invalid("max_udp_payload_size below 1200"));
                    }
                }
                id::INITIAL_MAX_DATA => params.initial_max_data = int()?,
                id::INITIAL_MAX_STREAM_DATA_BIDI_LOCAL => {
                    params.initial_max_stream_data_bidi_local = int()?
                }
                id::INITIAL_MAX_STREAM_DATA_BIDI_REMOTE => {
                    params.initial_max_stream_data_bidi_remote = int()?
                }
                id::INITIAL_MAX_STREAM_DATA_UNI => params.initial_max_stream_data_uni = int()?,
                id::INITIAL_MAX_STREAMS_BIDI | id::INITIAL_MAX_STREAMS_UNI => {
                    let max = int()?;
                    // Section 4.6: stream counts above 2^60 are invalid.
                    if max > 1 << 60 {
                        return Err(invalid("stream limit above 2^60"));
                    }
                    if id == id::INITIAL_MAX_STREAMS_BIDI {
                        params.initial_max_streams_bidi = max;
                    } else {
                        params.initial_max_streams_uni = max;
                    }
                }
                id::ACK_DELAY_EXPONENT => {
                    params.ack_delay_exponent = int()?;
                    if params.ack_delay_exponent > 20 {
                        return Err(invalid("ack_delay_exponent above 20"));
                    }
                }
                id::MAX_ACK_DELAY => {
                    params.max_ack_delay = int()?;
                    if params.max_ack_delay >= 1 << 14 {
                        return Err(invalid("max_ack_delay of 2^14 or more"));
                    }
                }
                id::DISABLE_ACTIVE_MIGRATION => {
                    if !value.is_empty() {
                        return Err(invalid("disable_active_migration has a value"));
                    }
                    params.disable_active_migration = true;
                }
                id::ACTIVE_CONNECTION_ID_LIMIT => {
                    params.active_connection_id_limit = int()?;
                    if params.active_connection_id_limit < 2 {
                        return Err(invalid("active_connection_id_limit below 2"));
                    }
                }
                id::INITIAL_SOURCE_CONNECTION_ID => {
                    params.initial_source_connection_id = Some(cid()?)
                }
                _ => unreachable!("ids above 0x10 are unknown"),
            }
        }
        seen_unknown.sort_unstable();
        if seen_unknown.windows(2).any(|w| w[0] == w[1]) {
            return Err(invalid("duplicate transport parameter"));
        }
        if params.initial_source_connection_id.is_none() {
            return Err(invalid("missing initial_source_connection_id"));
        }
        Ok(params)
    }

    /// Encodes these parameters, leaving out values equal to the default.
    pub fn encode(&self, out: &mut Vec<u8>) {
        let defaults = TransportParams::default();
        let bytes = |out: &mut Vec<u8>, id: u64, value: &[u8]| {
            varint::write(out, id);
            varint::write(out, value.len() as u64);
            out.extend_from_slice(value);
        };
        let int = |out: &mut Vec<u8>, id: u64, value: u64, default: u64| {
            if value != default {
                varint::write(out, id);
                varint::write(out, varint::size(value) as u64);
                varint::write(out, value);
            }
        };
        if let Some(cid) = &self.original_destination_connection_id {
            bytes(out, id::ORIGINAL_DESTINATION_CONNECTION_ID, cid.as_slice());
        }
        int(
            out,
            id::MAX_IDLE_TIMEOUT,
            self.max_idle_timeout,
            defaults.max_idle_timeout,
        );
        if let Some(token) = &self.stateless_reset_token {
            bytes(out, id::STATELESS_RESET_TOKEN, token);
        }
        int(
            out,
            id::MAX_UDP_PAYLOAD_SIZE,
            self.max_udp_payload_size,
            defaults.max_udp_payload_size,
        );
        int(out, id::INITIAL_MAX_DATA, self.initial_max_data, 0);
        int(
            out,
            id::INITIAL_MAX_STREAM_DATA_BIDI_LOCAL,
            self.initial_max_stream_data_bidi_local,
            0,
        );
        int(
            out,
            id::INITIAL_MAX_STREAM_DATA_BIDI_REMOTE,
            self.initial_max_stream_data_bidi_remote,
            0,
        );
        int(
            out,
            id::INITIAL_MAX_STREAM_DATA_UNI,
            self.initial_max_stream_data_uni,
            0,
        );
        int(
            out,
            id::INITIAL_MAX_STREAMS_BIDI,
            self.initial_max_streams_bidi,
            0,
        );
        int(
            out,
            id::INITIAL_MAX_STREAMS_UNI,
            self.initial_max_streams_uni,
            0,
        );
        int(
            out,
            id::ACK_DELAY_EXPONENT,
            self.ack_delay_exponent,
            defaults.ack_delay_exponent,
        );
        int(
            out,
            id::MAX_ACK_DELAY,
            self.max_ack_delay,
            defaults.max_ack_delay,
        );
        if self.disable_active_migration {
            bytes(out, id::DISABLE_ACTIVE_MIGRATION, &[]);
        }
        int(
            out,
            id::ACTIVE_CONNECTION_ID_LIMIT,
            self.active_connection_id_limit,
            defaults.active_connection_id_limit,
        );
        if let Some(cid) = &self.initial_source_connection_id {
            bytes(out, id::INITIAL_SOURCE_CONNECTION_ID, cid.as_slice());
        }
        if let Some(cid) = &self.retry_source_connection_id {
            bytes(out, id::RETRY_SOURCE_CONNECTION_ID, cid.as_slice());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn client(extra: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        TransportParams {
            initial_source_connection_id: ConnectionId::new(&[5; 8]),
            initial_max_data: 1 << 20,
            initial_max_streams_bidi: 100,
            max_idle_timeout: 30_000,
            ..TransportParams::default()
        }
        .encode(&mut out);
        out.extend_from_slice(extra);
        out
    }

    #[test]
    fn client_parameters_round_trip_and_ignore_unknown_ones() {
        // Reserved id 27 (31 * 0 + 27) with a junk value.
        let parsed = TransportParams::parse_client(&client(&[27, 3, 1, 2, 3])).unwrap();
        assert_eq!(parsed.initial_max_data, 1 << 20);
        assert_eq!(parsed.initial_max_streams_bidi, 100);
        assert_eq!(parsed.max_idle_timeout, 30_000);
        assert_eq!(parsed.ack_delay_exponent, 3, "default");
        assert_eq!(
            parsed.initial_source_connection_id,
            ConnectionId::new(&[5; 8])
        );
    }

    #[test]
    fn invalid_client_parameters_are_rejected() {
        let reject = |extra: &[u8]| {
            let err = TransportParams::parse_client(&client(extra)).unwrap_err();
            assert_eq!(err.code, code::TRANSPORT_PARAMETER_ERROR, "{extra:?}");
        };
        reject(&[0x00, 1, 9]); // original_destination_connection_id
        reject(&[0x02, 16, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]); // stateless_reset_token
        reject(&[0x03, 2, 0x44, 0xaf]); // max_udp_payload_size 1199
        reject(&[0x0a, 1, 21]); // ack_delay_exponent
        reject(&[0x0b, 4, 0x80, 0, 0x40, 0]); // max_ack_delay 2^14
        reject(&[0x0e, 1, 1]); // active_connection_id_limit
        reject(&[0x0c, 1, 0]); // disable_active_migration with a value
        reject(&[0x04, 2, 5, 0]); // integer with trailing bytes
        reject(&[0x01, 1, 9]); // duplicate max_idle_timeout
        reject(&[27, 0, 27, 0]); // duplicate unknown parameter
        assert!(
            TransportParams::parse_client(&[0x04, 1, 9]).is_err(),
            "no initial_source_connection_id"
        );
    }

    #[test]
    fn server_parameters_include_connection_ids() {
        let params = TransportParams {
            original_destination_connection_id: ConnectionId::new(&[1; 8]),
            initial_source_connection_id: ConnectionId::new(&[2; 8]),
            stateless_reset_token: Some([7; 16]),
            ..TransportParams::default()
        };
        let mut out = Vec::new();
        params.encode(&mut out);
        assert_eq!(&out[..10], &[0x00, 8, 1, 1, 1, 1, 1, 1, 1, 1]);
        assert!(
            out.windows(10)
                .any(|w| w == [0x0f, 8, 2, 2, 2, 2, 2, 2, 2, 2])
        );
        // A client parser refuses these, which is the point.
        assert!(TransportParams::parse_client(&out).is_err());
    }
}
