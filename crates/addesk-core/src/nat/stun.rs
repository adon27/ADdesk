//! A minimal STUN Binding client (RFC 8489): asks a STUN server which public
//! address our UDP socket appears as, for the server-reflexive candidate.
//!
//! Only what that needs: build a Binding request, recognise the response to
//! one of our own transactions, and read its XOR-MAPPED-ADDRESS. ICE's own
//! STUN checks (between the peers) are str0m's and never come here: they
//! carry other transaction IDs.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

const MAGIC_COOKIE: u32 = 0x2112_A442;
const BINDING_REQUEST: u16 = 0x0001;
const BINDING_SUCCESS: u16 = 0x0101;
const ATTR_MAPPED_ADDRESS: u16 = 0x0001;
const ATTR_XOR_MAPPED_ADDRESS: u16 = 0x0020;
const HEADER_LEN: usize = 20;

/// A STUN transaction ID.
pub type TransactionId = [u8; 12];

/// A Binding request with no attributes.
pub fn binding_request(id: &TransactionId) -> Vec<u8> {
    let mut m = Vec::with_capacity(HEADER_LEN);
    m.extend_from_slice(&BINDING_REQUEST.to_be_bytes());
    m.extend_from_slice(&0u16.to_be_bytes()); // attributes length
    m.extend_from_slice(&MAGIC_COOKIE.to_be_bytes());
    m.extend_from_slice(id);
    m
}

/// Whether `data` looks like a STUN message (RFC 8489 § 6, first two bits
/// zero and the magic cookie), and if so its transaction ID.
pub fn transaction_id(data: &[u8]) -> Option<TransactionId> {
    if data.len() < HEADER_LEN || data[0] & 0xC0 != 0 {
        return None;
    }
    if u32::from_be_bytes(data[4..8].try_into().unwrap()) != MAGIC_COOKIE {
        return None;
    }
    Some(data[8..20].try_into().unwrap())
}

/// The mapped address in a Binding success response, if `data` is one.
/// Prefers XOR-MAPPED-ADDRESS; falls back to the old MAPPED-ADDRESS.
pub fn mapped_address(data: &[u8]) -> Option<SocketAddr> {
    let id = transaction_id(data)?;
    if u16::from_be_bytes([data[0], data[1]]) != BINDING_SUCCESS {
        return None;
    }
    let len = u16::from_be_bytes([data[2], data[3]]) as usize;
    let body = data.get(HEADER_LEN..HEADER_LEN + len)?;
    let mut plain = None;
    let mut i = 0;
    while i + 4 <= body.len() {
        let kind = u16::from_be_bytes([body[i], body[i + 1]]);
        let alen = u16::from_be_bytes([body[i + 2], body[i + 3]]) as usize;
        let value = body.get(i + 4..i + 4 + alen)?;
        match kind {
            ATTR_XOR_MAPPED_ADDRESS => return parse_address(value, Some(&id)),
            ATTR_MAPPED_ADDRESS => plain = parse_address(value, None),
            _ => {}
        }
        i += 4 + alen.div_ceil(4) * 4; // attributes are padded to 4 bytes
    }
    plain
}

/// Parses a (XOR-)MAPPED-ADDRESS value. With `xor_id`, undoes the XOR with
/// the magic cookie (and, for IPv6, the transaction ID).
fn parse_address(v: &[u8], xor_id: Option<&TransactionId>) -> Option<SocketAddr> {
    if v.len() < 4 {
        return None;
    }
    let cookie = MAGIC_COOKIE.to_be_bytes();
    let mut port = u16::from_be_bytes([v[2], v[3]]);
    if xor_id.is_some() {
        port ^= (MAGIC_COOKIE >> 16) as u16;
    }
    let ip = match v[1] {
        0x01 => {
            let mut b: [u8; 4] = v.get(4..8)?.try_into().ok()?;
            if xor_id.is_some() {
                for (x, c) in b.iter_mut().zip(cookie) {
                    *x ^= c;
                }
            }
            IpAddr::V4(Ipv4Addr::from(b))
        }
        0x02 => {
            let mut b: [u8; 16] = v.get(4..20)?.try_into().ok()?;
            if let Some(id) = xor_id {
                let key: Vec<u8> = cookie.iter().chain(id.iter()).copied().collect();
                for (x, k) in b.iter_mut().zip(key) {
                    *x ^= k;
                }
            }
            IpAddr::V6(Ipv6Addr::from(b))
        }
        _ => return None,
    };
    Some(SocketAddr::new(ip, port))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A Binding success response as a server would build it.
    fn response(id: &TransactionId, addr: SocketAddr, xor: bool) -> Vec<u8> {
        let cookie = MAGIC_COOKIE.to_be_bytes();
        let (family, mut ip): (u8, Vec<u8>) = match addr.ip() {
            IpAddr::V4(v) => (1, v.octets().to_vec()),
            IpAddr::V6(v) => (2, v.octets().to_vec()),
        };
        let mut port = addr.port();
        if xor {
            port ^= (MAGIC_COOKIE >> 16) as u16;
            let key: Vec<u8> = cookie.iter().chain(id.iter()).copied().collect();
            for (x, k) in ip.iter_mut().zip(key) {
                *x ^= k;
            }
        }
        // An unknown attribute with padding first, to check skipping.
        let mut attrs = vec![0x80, 0x22, 0x00, 0x03, b'a', b'b', b'c', 0];
        attrs.extend_from_slice(&(if xor { ATTR_XOR_MAPPED_ADDRESS } else { ATTR_MAPPED_ADDRESS }).to_be_bytes());
        attrs.extend_from_slice(&((4 + ip.len()) as u16).to_be_bytes());
        attrs.extend_from_slice(&[0, family]);
        attrs.extend_from_slice(&port.to_be_bytes());
        attrs.extend_from_slice(&ip);
        let mut m = BINDING_SUCCESS.to_be_bytes().to_vec();
        m.extend_from_slice(&(attrs.len() as u16).to_be_bytes());
        m.extend_from_slice(&cookie);
        m.extend_from_slice(id);
        m.extend_from_slice(&attrs);
        m
    }

    #[test]
    fn a_request_is_a_well_formed_binding_request() {
        let id = [7u8; 12];
        let r = binding_request(&id);
        assert_eq!(r.len(), 20);
        assert_eq!(&r[0..4], &[0x00, 0x01, 0x00, 0x00]);
        assert_eq!(transaction_id(&r), Some(id));
    }

    #[test]
    fn mapped_addresses_are_read_for_ipv4_and_ipv6_xor_and_plain() {
        let id = [0x5a; 12];
        for addr in ["203.0.113.7:51234", "[2001:db8::1]:3478"] {
            let addr: SocketAddr = addr.parse().unwrap();
            assert_eq!(mapped_address(&response(&id, addr, true)), Some(addr));
            assert_eq!(mapped_address(&response(&id, addr, false)), Some(addr));
        }
    }

    #[test]
    fn non_stun_and_truncated_data_is_not_mistaken_for_a_response() {
        let id = [1u8; 12];
        let good = response(&id, "198.51.100.2:9".parse().unwrap(), true);
        assert!(mapped_address(&good[..good.len() - 3]).is_none(), "truncated");
        assert!(transaction_id(&[0x80; 40]).is_none(), "RTP-like first byte");
        assert!(transaction_id(&[0x16, 0xfe, 0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]).is_none(), "DTLS");
        assert!(mapped_address(&binding_request(&id)).is_none(), "a request is not a response");
    }
}
