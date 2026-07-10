use std::fmt::Write;
use std::time::SystemTime;

use base64::Engine;
use bytes::{Bytes, BytesMut};
use httpdate::fmt_http_date;

use crate::obfs::{Obfs, Result, Stage, State};

#[derive(Debug)]
pub struct Http {
    host:   String,
    uri:    String,
    method: String,
    port:   u16,
}

impl Http {
    pub fn new(host: String, uri: String, method: String, port: u16) -> Self {
        Self {
            host,
            uri,
            method,
            port,
        }
    }

    fn discard_header(&self, buf: &mut BytesMut, state: &mut State) -> Result {
        if state.dec_stage != Stage::Initial {
            return Result::Okay;
        }

        if let Some(pos) = buf.windows(4).position(|window| window == b"\r\n\r\n") {
            let _ = buf.split_to(pos + 4);
            state.dec_stage = Stage::Continue;
            return Result::Okay;
        }

        Result::NeedMore
    }
}

impl Obfs for Http {
    fn name(&self) -> &str {
        "http"
    }

    fn encode_request(&self, buf: &mut BytesMut, state: &mut State) {
        if state.enc_stage != Stage::Initial {
            return;
        }

        state.enc_stage = Stage::Continue;

        let method = &self.method;
        let uri = &self.uri;
        let host_port = if self.port != 80 {
            format!("{}:{}", self.host, self.port)
        } else {
            self.host.clone()
        };
        let ua_major: u8 = (rand::random::<u16>() % 51) as u8;
        let ua_minor: u8 = (rand::random::<u8>() % 2) as u8;
        let key_raw: [u8; 16] = rand::random();
        let ws_key = base64::engine::general_purpose::STANDARD.encode(&key_raw);

        let content_length = buf.len();
        let mut header =
            String::with_capacity(162 + method.len() + uri.len() + host_port.len() + ws_key.len());

        use std::fmt::Write;
        write!(
            header,
            "{method} {uri} HTTP/1.1\r\n\
Host: {host_port}\r\n\
User-Agent: curl/7.{ua_major}.{ua_minor}\r\n\
Upgrade: websocket\r\n\
Connection: Upgrade\r\n\
Sec-WebSocket-Key: {ws_key}\r\n\
Content-Length: {content_length}\r\n\
\r\n"
        )
        .expect("writing to String should never fail");

        let mut with_header = BytesMut::with_capacity(header.len() + buf.len());
        with_header.extend_from_slice(header.as_bytes());
        with_header.extend_from_slice(buf.as_ref());
        *buf = with_header;
    }

    fn encode_response(&self, buf: &mut BytesMut, state: &mut State) {
        if state.enc_stage != Stage::Initial {
            return;
        }

        state.enc_stage = Stage::Continue;

        let server_major: u8 = (rand::random::<u8>() % 11) as u8;
        let server_minor: u8 = (rand::random::<u8>() % 12) as u8;
        let date = fmt_http_date(SystemTime::now());
        let key_raw: [u8; 16] = rand::random();
        let ws_accept = base64::engine::general_purpose::STANDARD.encode(key_raw);
        let mut header = String::with_capacity(156 + date.len() + ws_accept.len());

        write!(
            header,
            "HTTP/1.1 101 Switching Protocols\r\n\
Server: nginx/1.{server_major}.{server_minor}\r\n\
Date: {date}\r\n\
Upgrade: websocket\r\n\
Connection: Upgrade\r\n\
Sec-WebSocket-Accept: {ws_accept}\r\n\
\r\n"
        )
        .expect("writing to String should never fail");

        let mut with_header = BytesMut::with_capacity(header.len() + buf.len());
        with_header.extend_from_slice(header.as_bytes());
        with_header.extend_from_slice(buf.as_ref());
        *buf = with_header;
    }

    fn decode_request(&self, buf: &mut BytesMut, state: &mut State) -> Result {
        self.discard_header(buf, state)
    }

    fn decode_response(&self, buf: &mut BytesMut, state: &mut State) -> Result {
        self.discard_header(buf, state)
    }

    fn check_header(&self, buf: &Bytes) -> Result {
        let data = buf.as_ref();

        // First line verification

        let firstline_end = match data.iter().position(|&b| b == b'\n') {
            Some(pos) => pos,
            None => return Result::NeedMore,
        };

        if data.len() < 15 {
            return Result::Error("Header too short".to_string());
        }

        if firstline_end < 9
            || !data[(firstline_end - 9)..(firstline_end - 1)].eq_ignore_ascii_case(b"HTTP/1.1")
        {
            return Result::Error("Invalid HTTP version".to_string());
        }

        // Method must match if configured
        if !self.method.is_empty() && !data.starts_with(self.method.as_bytes()) {
            return Result::Error("HTTP method mismatch".to_string());
        }

        // Scan headers line by line looking for Upgrade and Host

        let mut protocol_ok = false;
        let mut host_ok = false;
        let mut pos = firstline_end + 1;
        let mut found_end = false;

        while pos < data.len() {
            // Retrieve an entire line at once.
            let line_end = match data[pos..].windows(2).position(|w| w == b"\r\n") {
                Some(p) => pos + p,
                None => break, // incomplete, no \r\n yet
            };

            let line = &data[pos..line_end];
            // The last line
            if line.is_empty() {
                found_end = true;
                break;
            }

            if line.len() > 8 && line[..8].eq_ignore_ascii_case(b"Upgrade:") {
                if !line[8..].trim_ascii().eq_ignore_ascii_case(b"websocket") {
                    return Result::Error("Upgrade header mismatch".to_string());
                }
                protocol_ok = true;
            }

            if !self.host.is_empty() && line.len() > 5 && line[..5].eq_ignore_ascii_case(b"Host:") {
                let host_port = line[5..].trim_ascii();

                let hostname = if host_port.starts_with(b"[") {
                    if let Some(end_bracket) = host_port.iter().position(|&b| b == b']') {
                        &host_port[1..end_bracket]
                    } else {
                        &[]
                    }
                } else {
                    match host_port.iter().rposition(|&b| b == b':') {
                        Some(pos) => &host_port[..pos],
                        None => host_port,
                    }
                };

                if hostname.is_empty() || !hostname.eq_ignore_ascii_case(self.host.as_bytes()) {
                    return Result::Error("Host header mismatch".to_string());
                }
                host_ok = true;
            }

            pos = line_end + 2;
        }

        if !found_end {
            return Result::NeedMore;
        }

        if !protocol_ok || (!self.host.is_empty() && !host_ok) {
            return Result::Error("Required headers missing or invalid".to_string());
        }

        Result::Okay
    }

    fn disable(&self, state: &mut State) {
        state.enc_stage = Stage::Disable;
        state.dec_stage = Stage::Disable;
    }

    fn is_enabled(&self, state: &mut State) -> bool {
        state.enc_stage != Stage::Disable && state.dec_stage != Stage::Disable
    }

    fn allows_empty_body(&self) -> bool {
        true
    }
}
