//! Video encode and decode (H.264).

pub mod i420;
pub mod h264;

pub use h264::{CodecError, H264Decoder, H264Encoder};

use addesk_capture::Frame;

/// One encoded video frame.
#[derive(Debug, Clone)]
pub struct EncodedFrame {
    /// H.264 data in Annex B format.
    pub data: Vec<u8>,
    /// True if the frame can be decoded without any earlier frame.
    pub key_frame: bool,
}

pub trait VideoEncoder {
    type Error: std::error::Error;

    /// Encodes one frame. `force_key_frame` asks for a frame that stands alone.
    fn encode(
        &mut self,
        frame: &Frame,
        force_key_frame: bool,
    ) -> Result<EncodedFrame, Self::Error>;
}

pub trait VideoDecoder {
    type Error: std::error::Error;

    /// Decodes one frame. Returns `None` if the decoder needs more data first.
    fn decode(&mut self, data: &[u8]) -> Result<Option<Frame>, Self::Error>;
}
