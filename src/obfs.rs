use bytes::{Bytes, BytesMut};

pub trait Obfs: Send + Sync {
    fn encode_request(&self, buf: &mut BytesMut, state: &mut State);
    fn encode_response(&self, buf: &mut BytesMut, state: &mut State);

    fn decode_request(&self, buf: &mut BytesMut, state: &mut State) -> Result;
    fn decode_response(&self, buf: &mut BytesMut, state: &mut State) -> Result;

    fn check_header(&self, data: &Bytes) -> Result;
    fn disable(&self, state: &mut State);
    fn is_enabled(&self, state: &mut State) -> bool;
    fn send_empty(&self) -> bool;
}

pub struct Dummy {}

impl Dummy {
    pub fn new() -> Self {
        Self {}
    }
}

impl Obfs for Dummy {
    fn encode_request(&self, _buf: &mut BytesMut, _state: &mut State) {}
    fn encode_response(&self, _buf: &mut BytesMut, _state: &mut State) {}

    fn decode_request(&self, _buf: &mut BytesMut, _state: &mut State) -> Result {
        Result::Okay
    }
    fn decode_response(&self, _buf: &mut BytesMut, _state: &mut State) -> Result {
        Result::Okay
    }

    fn check_header(&self, _data: &Bytes) -> Result {
        Result::Okay
    }
    fn disable(&self, state: &mut State) {
        state.encode_stage = Stage::Disable;
        state.decode_stage = Stage::Disable;
    }
    fn is_enabled(&self, state: &mut State) -> bool {
        state.encode_stage != Stage::Disable && state.decode_stage != Stage::Disable
    }
    fn send_empty(&self) -> bool {
        true
    }
}

#[derive(Debug)]
pub struct State {
    pub encode_stage: Stage,
    pub decode_stage: Stage,
    pub buffer:       BytesMut,
    pub frame:        Frame, // TLS only
}

impl Default for State {
    fn default() -> Self {
        Self {
            encode_stage: Stage::Disable,
            decode_stage: Stage::Disable,
            buffer:       BytesMut::with_capacity(2048),
            frame:        Frame {
                idx: 0,
                len: 0,
                buf: [0; 2],
            },
        }
    }
}

impl State {
    pub fn new() -> Self {
        Self {
            encode_stage: Stage::Initial,
            decode_stage: Stage::Initial,
            buffer:       BytesMut::with_capacity(2048),
            frame:        Frame {
                idx: 0,
                len: 0,
                buf: [0; 2],
            },
        }
    }
}

#[derive(Debug)]
pub struct Frame {
    pub idx: isize,
    pub len: u16,
    pub buf: [u8; 2],
}

#[derive(Debug, PartialEq, Eq)]
pub enum Stage {
    Disable,
    Initial,
    Continue,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Result {
    Okay,
    NeedMore,
    Error(String),
}
