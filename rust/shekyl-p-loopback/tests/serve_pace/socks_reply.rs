// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Where the SOCKS reply ends and the fetch response begins.
//!
//! The relay forwards every byte unchanged. It still has to know the
//! first response byte, because that is where the pace and the body-gap
//! clock start. `shekyl-socks` consumes this reply for a persona
//! isolation on a stream of its own; the relay already holds the bytes
//! in a buffer, so this cursor counts the same reply without taking the
//! stream.

/// SOCKS5. `shekyl_socks` speaks this version and no other.
const SOCKS_VERSION: u8 = 0x05;
/// The method [`shekyl_socks::Isolation::Persona`] offers, and the one
/// the server must select.
const METHOD_USERPASS: u8 = 0x02;
/// RFC 1929 version.
const USERPASS_VERSION: u8 = 0x01;
/// A succeeded method, authentication, or connect reply.
const SUCCEEDED: u8 = 0x00;
const ATYP_V4: u8 = 0x01;
const ATYP_NAME: u8 = 0x03;
const ATYP_V6: u8 = 0x04;

const METHOD_REPLY_LEN: u8 = 2;
const AUTH_REPLY_LEN: u8 = 2;
const CONNECT_HEAD_LEN: usize = 4;
const PORT_LEN: usize = 2;
const V4_ADDR_LEN: usize = 4;
const V6_ADDR_LEN: usize = 16;

/// How much of a byte stream is still the server's SOCKS reply.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SocksReplyCursor {
    Method {
        got: u8,
    },
    Auth {
        got: u8,
    },
    ConnectHead {
        got: u8,
        head: [u8; CONNECT_HEAD_LEN],
    },
    /// The first tail byte of a domain bind address is its length.
    NameLen,
    ConnectTail {
        left: usize,
    },
    /// The next byte is the fetch response.
    Done,
    /// The reply is not the persona greeting's. The length from here is
    /// not something this cursor knows.
    Refused,
}

impl SocksReplyCursor {
    pub(crate) fn new() -> Self {
        Self::Method { got: 0 }
    }

    pub(crate) fn is_done(self) -> bool {
        matches!(self, Self::Done)
    }

    pub(crate) fn is_refused(self) -> bool {
        matches!(self, Self::Refused)
    }

    /// Consume the leading SOCKS bytes of `bytes`.
    ///
    /// The returned length is how much of `bytes` is still the reply.
    /// The rest is response. A [`Self::Refused`] cursor has stopped at
    /// the byte that made the reply unrecognisable.
    pub(crate) fn take(mut self, bytes: &[u8]) -> (Self, usize) {
        let mut at = 0;
        while at < bytes.len() {
            if self.is_done() || self.is_refused() {
                break;
            }
            let (next, used) = self.consume_one(bytes[at]);
            at += used;
            self = next;
            if used == 0 {
                break;
            }
        }
        (self, at)
    }

    fn consume_one(self, byte: u8) -> (Self, usize) {
        match self {
            Self::Method { got } => Self::method_byte(got, byte),
            Self::Auth { got } => Self::auth_byte(got, byte),
            Self::ConnectHead { got, head } => connect_head_byte(got, head, byte),
            Self::NameLen => {
                let left = usize::from(byte) + PORT_LEN;
                (Self::ConnectTail { left }, 1)
            }
            Self::ConnectTail { left } => {
                let left = left.saturating_sub(1);
                if left == 0 {
                    (Self::Done, 1)
                } else {
                    (Self::ConnectTail { left }, 1)
                }
            }
            Self::Done | Self::Refused => (self, 0),
        }
    }

    fn method_byte(got: u8, byte: u8) -> (Self, usize) {
        let got = got + 1;
        if got == 1 && byte != SOCKS_VERSION {
            return (Self::Refused, 1);
        }
        if got == METHOD_REPLY_LEN && byte != METHOD_USERPASS {
            return (Self::Refused, 1);
        }
        let next = if got == METHOD_REPLY_LEN {
            Self::Auth { got: 0 }
        } else {
            Self::Method { got }
        };
        (next, 1)
    }

    fn auth_byte(got: u8, byte: u8) -> (Self, usize) {
        let got = got + 1;
        if got == 1 && byte != USERPASS_VERSION {
            return (Self::Refused, 1);
        }
        if got == AUTH_REPLY_LEN && byte != SUCCEEDED {
            return (Self::Refused, 1);
        }
        let next = if got == AUTH_REPLY_LEN {
            Self::ConnectHead {
                got: 0,
                head: [0; CONNECT_HEAD_LEN],
            }
        } else {
            Self::Auth { got }
        };
        (next, 1)
    }
}

fn connect_head_byte(
    got: u8,
    mut head: [u8; CONNECT_HEAD_LEN],
    byte: u8,
) -> (SocksReplyCursor, usize) {
    head[usize::from(got)] = byte;
    let got = got + 1;
    if usize::from(got) < CONNECT_HEAD_LEN {
        return (SocksReplyCursor::ConnectHead { got, head }, 1);
    }
    if head[0] != SOCKS_VERSION || head[2] != SUCCEEDED {
        return (SocksReplyCursor::Refused, 1);
    }
    let next = match head[3] {
        ATYP_V4 => SocksReplyCursor::ConnectTail {
            left: V4_ADDR_LEN + PORT_LEN,
        },
        ATYP_V6 => SocksReplyCursor::ConnectTail {
            left: V6_ADDR_LEN + PORT_LEN,
        },
        ATYP_NAME => SocksReplyCursor::NameLen,
        _ => SocksReplyCursor::Refused,
    };
    (next, 1)
}

/// A persona reply whose bind address is IPv4, then `response`.
pub(crate) fn persona_v4_reply(response: &[u8]) -> Vec<u8> {
    let mut bytes = vec![
        SOCKS_VERSION,
        METHOD_USERPASS,
        USERPASS_VERSION,
        SUCCEEDED,
        SOCKS_VERSION,
        SUCCEEDED,
        SUCCEEDED,
        ATYP_V4,
        0,
        0,
        0,
        0,
        0,
        0,
    ];
    bytes.extend_from_slice(response);
    bytes
}

#[test]
fn the_cursor_ends_at_the_first_response_byte() {
    let bytes = persona_v4_reply(b"RESP");
    let (cursor, socks_len) = SocksReplyCursor::new().take(&bytes);
    assert!(cursor.is_done());
    assert_eq!(socks_len, bytes.len() - 4);
    assert_eq!(&bytes[socks_len..], b"RESP");
}

#[test]
fn the_cursor_accepts_the_reply_one_byte_at_a_time() {
    let bytes = persona_v4_reply(b"Z");
    let mut cursor = SocksReplyCursor::new();
    let mut socks_len = 0;
    for byte in &bytes {
        let (next, took) = cursor.take(std::slice::from_ref(byte));
        cursor = next;
        socks_len += took;
    }
    assert!(cursor.is_done());
    assert_eq!(socks_len, bytes.len() - 1);
}

#[test]
fn the_cursor_counts_an_ipv6_bind_address() {
    let mut bytes = vec![
        SOCKS_VERSION,
        METHOD_USERPASS,
        USERPASS_VERSION,
        SUCCEEDED,
        SOCKS_VERSION,
        SUCCEEDED,
        SUCCEEDED,
        ATYP_V6,
    ];
    bytes.extend_from_slice(&[0u8; V6_ADDR_LEN + PORT_LEN]);
    bytes.push(b'Z');
    let (cursor, socks_len) = SocksReplyCursor::new().take(&bytes);
    assert!(cursor.is_done());
    assert_eq!(&bytes[socks_len..], b"Z");
}

#[test]
fn the_cursor_counts_a_name_bind_address() {
    let mut bytes = vec![
        SOCKS_VERSION,
        METHOD_USERPASS,
        USERPASS_VERSION,
        SUCCEEDED,
        SOCKS_VERSION,
        SUCCEEDED,
        SUCCEEDED,
        ATYP_NAME,
        3,
        b'a',
        b'b',
        b'c',
        0,
        0,
    ];
    bytes.push(b'Q');
    let (cursor, socks_len) = SocksReplyCursor::new().take(&bytes);
    assert!(cursor.is_done());
    assert_eq!(&bytes[socks_len..], b"Q");
}

#[test]
fn a_method_other_than_username_password_is_refused() {
    let (cursor, socks_len) = SocksReplyCursor::new().take(&[SOCKS_VERSION, 0x00]);
    assert!(cursor.is_refused());
    assert_eq!(socks_len, 2);
}
