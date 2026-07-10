use std::mem::size_of;
use std::time::{SystemTime, UNIX_EPOCH};

use bytes::{Buf, Bytes, BytesMut};

use crate::obfs::{Obfs, Result, Stage, State};

/// Returns the raw bytes of a `#[repr(C, packed)]` struct (wire-ready, big-endian fields).
fn as_bytes<T>(val: &T) -> &[u8] {
    unsafe { std::slice::from_raw_parts(val as *const T as *const u8, size_of::<T>()) }
}

/// Maps a byte slice to a packed struct reference without copying.
/// Returns `None` if the slice is too short.
fn from_bytes<T>(buf: &[u8]) -> Option<&T> {
    if buf.len() < size_of::<T>() {
        None
    } else {
        Some(unsafe { &*(buf.as_ptr() as *const T) })
    }
}

#[repr(C, packed)]
#[derive(Debug, Copy, Clone)]
pub struct ClientHello {
    pub content_type:      u8,
    pub version:           [u8; 2],
    pub len:               [u8; 2],
    pub handshake_type:    u8,
    pub handshake_len_1:   u8,
    pub handshake_len_2:   [u8; 2],
    pub handshake_version: [u8; 2],
    pub random_unix_time:  [u8; 4],
    pub random_bytes:      [u8; 28],
    pub session_id_len:    u8,
    pub session_id:        [u8; 32],
    pub cipher_suites_len: [u8; 2],
    pub cipher_suites:     [u8; 56],
    pub comp_methods_len:  u8,
    pub comp_methods:      [u8; 1],
    pub ext_len:           [u8; 2],
}

const DEFAULT_CLIENT_HELLO: ClientHello = ClientHello {
    content_type:      0x16,
    version:           [0x03, 0x01],
    len:               [0; 2],
    handshake_type:    0x01,
    handshake_len_1:   0,
    handshake_len_2:   [0; 2],
    handshake_version: [0x03, 0x03],
    random_unix_time:  [0; 4],
    random_bytes:      [0; 28],
    session_id_len:    0x20, // 32
    session_id:        [0; 32],
    cipher_suites_len: [0x00, 0x38], // 56 => 56/2=28
    cipher_suites:     [
        0xc0, 0x2c, // TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
        0xc0, 0x30, // TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
        0x00, 0x9f, // TLS_DHE_RSA_WITH_AES_256_GCM_SHA384
        0xcc, 0xa9, // TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256
        0xcc, 0xa8, // TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256
        0xcc, 0xaa, // TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256
        0xc0, 0x2b, // TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
        0xc0, 0x2f, // TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
        0x00, 0x9e, // TLS_DHE_RSA_WITH_AES_128_GCM_SHA256
        0xc0, 0x24, // TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384
        0xc0, 0x28, // TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384
        0x00, 0x6b, // TLS_DHE_RSA_WITH_AES_256_CBC_SHA256
        0xc0, 0x23, // TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256
        0xc0, 0x27, // TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256
        0x00, 0x67, // TLS_DHE_RSA_WITH_AES_128_CBC_SHA256
        0xc0, 0x0a, // TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA
        0xc0, 0x14, // TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA
        0x00, 0x39, // TLS_DHE_RSA_WITH_AES_256_CBC_SHA
        0xc0, 0x09, // TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA
        0xc0, 0x13, // TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA
        0x00, 0x33, // TLS_DHE_RSA_WITH_AES_128_CBC_SHA
        0x00, 0x9d, // TLS_RSA_WITH_AES_256_GCM_SHA384
        0x00, 0x9c, // TLS_RSA_WITH_AES_128_GCM_SHA256
        0x00, 0x3d, // TLS_RSA_WITH_AES_256_CBC_SHA256
        0x00, 0x3c, // TLS_RSA_WITH_AES_128_CBC_SHA256
        0x00, 0x35, // TLS_RSA_WITH_AES_256_CBC_SHA
        0x00, 0x2f, // TLS_RSA_WITH_AES_128_CBC_SHA
        0x00, 0xff, // TLS_EMPTY_RENEGOTIATION_INFO_SCSV
    ],
    comp_methods_len:  1,
    comp_methods:      [0],
    ext_len:           [0; 2],
};

#[repr(C, packed)]
#[derive(Debug, Copy, Clone)]
pub struct ExtServerName {
    pub ext_type:             [u8; 2],
    pub ext_len:              [u8; 2],
    pub server_name_list_len: [u8; 2],
    pub server_name_type:     u8,
    pub server_name_len:      [u8; 2],
    // followed by: server_name[server_name_len]
}

const DEFAULT_EXT_SERVER_NAME: ExtServerName = ExtServerName {
    ext_type:             [0x00, 0x00],
    ext_len:              [0; 2],
    server_name_list_len: [0; 2],
    server_name_type:     0x00,
    server_name_len:      [0; 2],
};

#[repr(C, packed)]
#[derive(Debug, Copy, Clone)]
pub struct ExtSessionTicket {
    pub session_ticket_type:    [u8; 2],
    pub session_ticket_ext_len: [u8; 2],
    // followed by: session_ticket[session_ticket_ext_len]
}

const DEFAULT_EXT_SESSION_TICKET: ExtSessionTicket = ExtSessionTicket {
    session_ticket_type:    [0x00, 0x23],
    session_ticket_ext_len: [0; 2],
};

#[repr(C, packed)]
#[derive(Debug, Copy, Clone)]
pub struct ExtOthers {
    pub ec_point_formats_ext_type:      [u8; 2],
    pub ec_point_formats_ext_len:       [u8; 2],
    pub ec_point_formats_len:           u8,
    pub ec_point_formats:               [u8; 3],
    pub elliptic_curves_type:           [u8; 2],
    pub elliptic_curves_ext_len:        [u8; 2],
    pub elliptic_curves_len:            [u8; 2],
    pub elliptic_curves:                [u8; 8],
    pub sig_algos_type:                 [u8; 2],
    pub sig_algos_ext_len:              [u8; 2],
    pub sig_algos_len:                  [u8; 2],
    pub sig_algos:                      [u8; 30],
    pub encrypt_then_mac_type:          [u8; 2],
    pub encrypt_then_mac_ext_len:       [u8; 2],
    pub extended_master_secret_type:    [u8; 2],
    pub extended_master_secret_ext_len: [u8; 2],
}

const DEFAULT_EXT_OTHERS: ExtOthers = ExtOthers {
    ec_point_formats_ext_type:      [0x00, 0x0b],
    ec_point_formats_ext_len:       [0x00, 0x04],
    ec_point_formats_len:           3,
    // 0x00 => uncompressed
    // 0x01 => ansiX962_compressed_prime
    // 0x02 => ansiX962_compressed_char2
    ec_point_formats:               [0x01, 0x00, 0x02],
    elliptic_curves_type:           [0x00, 0x0a],
    elliptic_curves_ext_len:        [0x00, 0x0a], // 10
    elliptic_curves_len:            [0x00, 0x08], // 8
    elliptic_curves:                [
        0x00, 0x1d, // x25519
        0x00, 0x17, // secp256r1
        0x00, 0x19, // secp521r1
        0x00, 0x18, // secp384r1
    ],
    sig_algos_type:                 [0x00, 0x0d],
    sig_algos_ext_len:              [0x00, 0x20], // 32
    sig_algos_len:                  [0x00, 0x1e], // 30 => 30/2=15
    sig_algos:                      [
        0x06, 0x01, // rsa_pkcs1_sha512
        0x06, 0x02, // rsa_pkcs1_sha384
        0x06, 0x03, // rsa_pkcs1_sha256
        0x05, 0x01, // rsa_pkcs1_sha256
        0x05, 0x02, // rsa_pkcs1_sha384
        0x05, 0x03, // rsa_pkcs1_sha512
        0x04, 0x01, // ecdsa_sha256
        0x04, 0x02, // ecdsa_sha384
        0x04, 0x03, // ecdsa_sha512
        0x03, 0x01, // rsa_sha224
        0x03, 0x02, // ecdsa_sha224
        0x03, 0x03, // rsa_sha1
        0x02, 0x01, // rsa_sha1
        0x02, 0x02, // ecdsa_sha1
        0x02, 0x03, // dsa_sha1
    ],
    encrypt_then_mac_type:          [0x00, 0x16],
    encrypt_then_mac_ext_len:       [0; 2],
    extended_master_secret_type:    [0x00, 0x17],
    extended_master_secret_ext_len: [0; 2],
};

#[repr(C, packed)]
#[derive(Debug, Copy, Clone)]
pub struct ServerHello {
    pub content_type:                   u8,
    pub version:                        [u8; 2],
    pub len:                            [u8; 2],
    pub handshake_type:                 u8,
    pub handshake_len_1:                u8,
    pub handshake_len_2:                [u8; 2],
    pub handshake_version:              [u8; 2],
    pub random_unix_time:               [u8; 4],
    pub random_bytes:                   [u8; 28],
    pub session_id_len:                 u8,
    pub session_id:                     [u8; 32],
    pub cipher_suite:                   [u8; 2],
    pub comp_method:                    u8,
    pub ext_len:                        [u8; 2],
    pub ext_renego_info_type:           [u8; 2],
    pub ext_renego_info_ext_len:        [u8; 2],
    pub ext_renego_info_len:            u8,
    pub extended_master_secret_type:    [u8; 2],
    pub extended_master_secret_ext_len: [u8; 2],
    pub ec_point_formats_ext_type:      [u8; 2],
    pub ec_point_formats_ext_len:       [u8; 2],
    pub ec_point_formats_len:           u8,
    pub ec_point_formats:               [u8; 1],
}

const DEFAULT_SERVER_HELLO: ServerHello = ServerHello {
    content_type:                   0x16,         // Handshake
    version:                        [0x03, 0x01], // TLS 1.0 record layer
    len:                            [0x39, 0x31], // 91
    handshake_type:                 0x02,
    handshake_len_1:                0,
    handshake_len_2:                [0x00, 0x57], // 87
    handshake_version:              [0x03, 0x03], // TLS 1.2
    random_unix_time:               [0; 4],
    random_bytes:                   [0; 28],
    session_id_len:                 0x20, // 32
    session_id:                     [0; 32],
    cipher_suite:                   [0xcc, 0xa8], // TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256
    comp_method:                    0,            // null compression
    ext_len:                        [0; 2],
    ext_renego_info_type:           [0xff, 0x01],
    ext_renego_info_ext_len:        [0x00, 0x01],
    ext_renego_info_len:            0,
    extended_master_secret_type:    [0x00, 0x17],
    extended_master_secret_ext_len: [0; 2],
    ec_point_formats_ext_type:      [0x00, 0x0b],
    ec_point_formats_ext_len:       [0x00, 0x02],
    ec_point_formats_len:           1,
    ec_point_formats:               [0x00],
};

#[repr(C, packed)]
#[derive(Debug, Copy, Clone)]
pub struct ChangeCipherSpec {
    pub content_type: u8,
    pub version:      [u8; 2],
    pub len:          [u8; 2],
    pub msg:          u8,
}

const DEFAULT_CHANGE_CIPHER_SPEC: ChangeCipherSpec = ChangeCipherSpec {
    content_type: 0x14,         // ChangeCipherSpec
    version:      [0x03, 0x03], // TLS 1.2
    len:          [0x00, 0x01],
    msg:          0x01,
};

#[repr(C, packed)]
#[derive(Debug, Copy, Clone)]
pub struct EncryptedHandshake {
    pub content_type: u8,
    pub version:      [u8; 2],
    pub len:          [u8; 2],
    // followed by: msg[len]
}

const DEFAULT_ENCRYPTED_HANDSHAKE: EncryptedHandshake = EncryptedHandshake {
    content_type: 0x16,         // Handshake Protocol
    version:      [0x03, 0x03], // TLS 1.2
    len:          [0; 2],
};

// +-------------+-------------+-------------+-------------+-------------+
// | ContentType | Version(MSB)| Version(LSB)| Length(2B)  | Payload     |
// +-------------+-------------+-------------+-------------+-------------+
// |     17      |     03      |     03      |    xx xx    | encrypted   |
const TLS_DATA_HEADER: [u8; 3] = [0x17, 0x03, 0x03];

#[derive(Debug)]
pub struct Tls {
    host: String,
}

impl Tls {
    pub fn new(host: String) -> Self {
        Self {
            host,
        }
    }

    fn encode_app_data(&self, buf: &mut BytesMut) {
        let buf_len = buf.len() as u16;
        let payload = buf.split();
        buf.extend_from_slice(&TLS_DATA_HEADER);
        buf.extend_from_slice(&buf_len.to_be_bytes());
        buf.unsplit(payload);
    }

    fn decode_app_data(&self, buf: &mut BytesMut, pos: usize, state: &mut State) -> Result {
        let mut scan_pos = pos;
        let mut data_end_pos = pos;

        while scan_pos < buf.len() {
            if state.frame.len == 0 {
                // STATE 1: Parsing a new TLS Frame Header
                // Validate and parse the 5-byte TLS record header byte-by-byte
                if state.frame.idx >= 0
                    && state.frame.idx < 3
                    && buf[scan_pos] != TLS_DATA_HEADER[state.frame.idx as usize]
                {
                    return Result::Error("Invalid TLS header".to_string());
                } else if state.frame.idx >= 3 && state.frame.idx < 5 {
                    state.frame.buf[(state.frame.idx - 3) as usize] = buf[scan_pos];
                } else if state.frame.idx < 0 {
                    data_end_pos += 1;
                }

                // Move forward to process the next header byte
                state.frame.idx += 1;
                scan_pos += 1;

                // Once all 5 bytes of the header are collected, parse the exact frame payload size
                if state.frame.idx == 5 {
                    state.frame.len = u16::from_be_bytes(state.frame.buf);
                    state.frame.idx = 0; // Reset index for the next frame header
                }
            } else {
                // STATE 2: Extracting and Compacting TLS Payload Data
                // Security check: Prevent malicious or malformed oversized TLS frames (standard max is 16KB, i.e., 1 << 14)
                if state.frame.len > (1 << 14) {
                    return Result::Error("TLS frame too large".to_string());
                }

                let remain_len = buf.len() - scan_pos;

                if remain_len >= state.frame.len as usize {
                    // Current buffer contains enough data to fully satisfy the current frame
                    buf.copy_within(
                        scan_pos..(scan_pos + state.frame.len as usize),
                        data_end_pos,
                    );
                    scan_pos += state.frame.len as usize;
                    data_end_pos += state.frame.len as usize;
                    state.frame.len = 0;
                } else {
                    // Incomplete frame; current buffer does not have enough bytes
                    buf.copy_within(scan_pos..(scan_pos + remain_len), data_end_pos);
                    scan_pos = buf.len();
                    data_end_pos += remain_len;
                    state.frame.len -= remain_len as u16;
                }
            }
        }

        // Truncate the buffer to discard the trailing redundant/dirty data left behind by the compaction
        buf.truncate(data_end_pos);

        Result::Okay
    }
}

impl Obfs for Tls {
    fn name(&self) -> &str {
        "tls1.2"
    }

    fn encode_request(&self, buf: &mut BytesMut, state: &mut State) {
        if state.enc_stage == Stage::Disable {
            return;
        }

        if state.enc_stage == Stage::Initial {
            let buf_len = buf.len();
            let hello_len = size_of::<ClientHello>();
            let server_name_len = size_of::<ExtServerName>();
            let host_len = self.host.len();
            let ticket_len = size_of::<ExtSessionTicket>();
            let other_ext_len = size_of::<ExtOthers>();
            let tls_len =
                buf_len + hello_len + server_name_len + host_len + ticket_len + other_ext_len;

            // Client Hello Header
            let mut hello = DEFAULT_CLIENT_HELLO.clone();
            hello.len = ((tls_len - 5) as u16).to_be_bytes();
            hello.handshake_len_2 = ((tls_len - 5 - 4) as u16).to_be_bytes();
            hello.random_unix_time = (SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_secs() as u32)
                .to_be_bytes();
            hello.random_bytes = rand::random();
            hello.session_id = rand::random();
            hello.ext_len = ((server_name_len + host_len + ticket_len + buf_len + other_ext_len)
                as u16)
                .to_be_bytes();

            // Session Ticket
            let mut ticket = DEFAULT_EXT_SESSION_TICKET.clone();
            ticket.session_ticket_ext_len = (buf_len as u16).to_be_bytes();

            // app data is here

            // SNI
            let mut sni = DEFAULT_EXT_SERVER_NAME.clone();
            sni.ext_len = ((host_len + 3 + 2) as u16).to_be_bytes();
            sni.server_name_list_len = ((host_len + 3) as u16).to_be_bytes();
            sni.server_name_len = (host_len as u16).to_be_bytes();

            // host is here

            // Other Extensions
            let others = DEFAULT_EXT_OTHERS.clone();

            let original_payload = buf.clone();
            buf.clear();
            buf.extend_from_slice(as_bytes(&hello));
            buf.extend_from_slice(as_bytes(&ticket));
            buf.extend_from_slice(&original_payload);
            buf.extend_from_slice(as_bytes(&sni));
            buf.extend_from_slice(self.host.as_bytes());
            buf.extend_from_slice(as_bytes(&others));

            state.enc_stage = Stage::Continue;
        } else if state.enc_stage == Stage::Continue {
            self.encode_app_data(buf);
        }
    }

    fn encode_response(&self, buf: &mut BytesMut, state: &mut State) {
        if state.enc_stage == Stage::Disable {
            return;
        }

        if state.enc_stage == Stage::Initial {
            let buf_len = buf.len();
            // let hello_len = size_of::<ServerHello>();
            // let change_cipher_len = size_of::<ChangeCipherSpec>();
            // let encrypted_handshake_len = size_of::<EncryptedHandshake>();
            // let tls_len = buf_len + hello_len + change_cipher_len + encrypted_handshake_len;

            // Server Hello Header
            let mut hello = DEFAULT_SERVER_HELLO.clone();
            hello.random_unix_time = (SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_secs() as u32)
                .to_be_bytes();
            hello.random_bytes = rand::random();

            // session id
            if state.buffer.is_empty() {
                hello.session_id = rand::random();
            } else {
                let prev_hello = from_bytes::<ServerHello>(&state.buffer).unwrap();
                hello.session_id.copy_from_slice(&prev_hello.session_id);
            }

            // Change Cipher Spec
            let change_cipher_spec = DEFAULT_CHANGE_CIPHER_SPEC.clone();

            // Encrypted Handshake
            let mut encrypted_handshake = DEFAULT_ENCRYPTED_HANDSHAKE.clone();
            encrypted_handshake.len = (buf_len as u16).to_be_bytes();

            // app data is here

            let original_payload = buf.clone();
            buf.clear();
            buf.extend_from_slice(as_bytes(&hello));
            buf.extend_from_slice(as_bytes(&change_cipher_spec));
            buf.extend_from_slice(as_bytes(&encrypted_handshake));
            buf.extend_from_slice(&original_payload);

            state.enc_stage = Stage::Continue;
        } else if state.enc_stage == Stage::Continue {
            self.encode_app_data(buf);
        }
    }

    fn decode_request(&self, buf: &mut BytesMut, state: &mut State) -> Result {
        if state.dec_stage == Stage::Disable {
            return Result::Okay;
        }

        if state.dec_stage == Stage::Initial {
            // Client Hello Header
            let hello_header_size = size_of::<ClientHello>();
            if buf.len() < hello_header_size {
                return Result::NeedMore;
            }

            let hello = from_bytes::<ClientHello>(buf).unwrap();
            if hello.content_type != DEFAULT_CLIENT_HELLO.content_type {
                return Result::Error("Invalid TLS content type".to_string());
            }

            // content_type + version + len (5 bytes)
            let hello_len = u16::from_be_bytes(hello.len) as usize + 5;

            // session_id
            state.buffer = hello.session_id.as_slice().into();

            // Session Ticket
            let ticket_offset = hello_header_size;
            let ticket_header_size = size_of::<ExtSessionTicket>();
            if buf.len() < ticket_offset + ticket_header_size {
                return Result::NeedMore;
            }

            let ticket = from_bytes::<ExtSessionTicket>(&buf[ticket_offset..]).unwrap();
            if ticket.session_ticket_type != DEFAULT_EXT_SESSION_TICKET.session_ticket_type {
                return Result::Error("Invalid TLS session ticket type".to_string());
            }

            // real data length
            let ticket_len = u16::from_be_bytes(ticket.session_ticket_ext_len) as usize;
            let payload_start = ticket_offset + ticket_header_size;

            if buf.len() < payload_start + ticket_len {
                return Result::NeedMore;
            }

            // real data + extra
            let mut new_buf =
                BytesMut::with_capacity(ticket_len + buf.len().saturating_sub(hello_len));
            // real data
            new_buf.extend_from_slice(&buf[payload_start..payload_start + ticket_len]);
            // extra
            if buf.len() > hello_len {
                new_buf.extend_from_slice(&buf[hello_len..]);
            }
            *buf = new_buf;

            state.dec_stage = Stage::Continue;

            // extra
            if buf.len() > ticket_len {
                return self.decode_app_data(buf, ticket_len, state);
            } else {
                state.frame.idx = (buf.len() - ticket_len) as isize;
            }
        } else if state.dec_stage == Stage::Continue {
            return self.decode_app_data(buf, 0, state);
        }

        Result::Okay
    }

    fn decode_response(&self, buf: &mut BytesMut, state: &mut State) -> Result {
        if state.dec_stage == Stage::Disable {
            return Result::Okay;
        }

        if state.dec_stage == Stage::Initial {
            // Server Hello Header
            let hello_len = size_of::<ServerHello>();
            if buf.len() < hello_len {
                return Result::NeedMore;
            }

            let hello = from_bytes::<ServerHello>(buf).unwrap();
            if hello.content_type != DEFAULT_SERVER_HELLO.content_type {
                return Result::Error("Invalid TLS content type".to_string());
            }

            // Change Cipher Spec
            let change_cipher_len = size_of::<ChangeCipherSpec>();
            // Encrypted Handshake
            let encrypt_handshake_len = size_of::<EncryptedHandshake>();
            if buf.len() < hello_len + change_cipher_len + encrypt_handshake_len {
                return Result::NeedMore;
            }

            let tls_header_len = hello_len + change_cipher_len + encrypt_handshake_len;
            let encrypted_handshake =
                from_bytes::<EncryptedHandshake>(&buf[hello_len + change_cipher_len..]).unwrap();
            let msg_len = u16::from_be_bytes(encrypted_handshake.len) as usize;

            // discard ServerHello + ChangeCipherSpec + EncryptedHandshake header
            buf.advance(tls_header_len);

            state.dec_stage = Stage::Continue;

            if buf.len() > msg_len {
                return self.decode_app_data(buf, msg_len, state);
            } else {
                state.frame.idx = (buf.len() as isize) - (msg_len as isize);
            }
        } else if state.dec_stage == Stage::Continue {
            return self.decode_app_data(buf, 0, state);
        }

        return Result::Okay;
    }

    fn check_header(&self, data: &Bytes) -> Result {
        if data.len() < 11 {
            return Result::NeedMore;
        }

        if data[0] == 0x16
            && data[1] == 0x03
            && data[2] == 0x01
            && data[5] == 0x01
            && data[9] == 0x03
            && data[10] == 0x03
        {
            Result::Okay
        } else {
            Result::Error("mismatch TLS Client Hello header".to_string())
        }
    }

    fn disable(&self, state: &mut State) {
        state.enc_stage = Stage::Disable;
        state.dec_stage = Stage::Disable;
    }

    fn is_enabled(&self, state: &mut State) -> bool {
        state.enc_stage != Stage::Disable && state.dec_stage != Stage::Disable
    }

    fn allows_empty_body(&self) -> bool {
        false
    }
}
