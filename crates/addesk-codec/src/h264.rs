//! H.264 encode and decode via OpenH264, tuned for low-latency screen content.

use addesk_capture::Frame;
use openh264::decoder::Decoder;
use openh264::encoder::{Encoder, EncoderConfig, FrameType, RateControlMode, UsageType};
use openh264::formats::YUVSource;
use openh264::OpenH264API;

use crate::i420::{i420_planes_to_bgra, I420Buffer};
use crate::{EncodedFrame, VideoDecoder, VideoEncoder};

/// Feed our I420 buffer straight to the encoder.
impl YUVSource for I420Buffer {
    fn dimensions(&self) -> (usize, usize) {
        (self.width as usize, self.height as usize)
    }
    fn strides(&self) -> (usize, usize, usize) {
        (
            self.width as usize,
            self.chroma_width() as usize,
            self.chroma_width() as usize,
        )
    }
    fn y(&self) -> &[u8] {
        self.y_plane()
    }
    fn u(&self) -> &[u8] {
        self.u_plane()
    }
    fn v(&self) -> &[u8] {
        self.v_plane()
    }
}

/// Errors from the H.264 codec.
#[derive(Debug)]
pub enum CodecError {
    OpenH264(openh264::Error),
}

impl std::fmt::Display for CodecError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CodecError::OpenH264(e) => write!(f, "openh264: {e}"),
        }
    }
}

impl std::error::Error for CodecError {}

impl From<openh264::Error> for CodecError {
    fn from(e: openh264::Error) -> Self {
        CodecError::OpenH264(e)
    }
}

/// An H.264 encoder tuned for screen sharing: screen-content mode, bitrate rate
/// control, no frame skipping (one input frame yields one output frame), and a
/// single encoder thread to keep latency predictable.
pub struct H264Encoder {
    inner: Encoder,
}

impl H264Encoder {
    /// Creates an encoder at the given target bitrate (bits per second) and
    /// maximum frame rate.
    pub fn new(target_bitrate_bps: u32, max_fps: f32) -> Result<Self, CodecError> {
        let config = EncoderConfig::new()
            .usage_type(UsageType::ScreenContentRealTime)
            .rate_control_mode(RateControlMode::Bitrate)
            .set_bitrate_bps(target_bitrate_bps)
            .max_frame_rate(max_fps)
            .enable_skip_frame(false)
            .set_multiple_thread_idc(1);
        let inner = Encoder::with_api_config(OpenH264API::from_source(), config)?;
        Ok(Self { inner })
    }
}

impl VideoEncoder for H264Encoder {
    type Error = CodecError;

    fn encode(
        &mut self,
        frame: &Frame,
        force_key_frame: bool,
    ) -> Result<EncodedFrame, Self::Error> {
        let yuv = I420Buffer::from_bgra(frame);
        if force_key_frame {
            self.inner.force_intra_frame();
        }
        let bitstream = self.inner.encode(&yuv)?;
        let key_frame = matches!(bitstream.frame_type(), FrameType::IDR | FrameType::I);
        Ok(EncodedFrame {
            data: bitstream.to_vec(),
            key_frame,
        })
    }
}

/// An H.264 decoder that returns BGRA frames.
pub struct H264Decoder {
    inner: Decoder,
}

impl H264Decoder {
    pub fn new() -> Result<Self, CodecError> {
        let inner = Decoder::new()?;
        Ok(Self { inner })
    }
}

impl VideoDecoder for H264Decoder {
    type Error = CodecError;

    fn decode(&mut self, data: &[u8]) -> Result<Option<Frame>, Self::Error> {
        match self.inner.decode(data)? {
            Some(yuv) => {
                let (w, h) = yuv.dimensions();
                let (sy, su, sv) = yuv.strides();
                let frame = i420_planes_to_bgra(
                    w as u32,
                    h as u32,
                    yuv.y(),
                    yuv.u(),
                    yuv.v(),
                    sy,
                    su,
                    sv,
                );
                Ok(Some(frame))
            }
            None => Ok(None),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A 64x64 BGRA frame with a horizontal gradient, so the encoder has real
    /// content to compress.
    fn gradient_frame(w: u32, h: u32) -> Frame {
        let mut data = vec![0u8; (w * h * 4) as usize];
        for y in 0..h {
            for x in 0..w {
                let o = ((y * w + x) * 4) as usize;
                data[o] = (x * 255 / w) as u8; // B
                data[o + 1] = (y * 255 / h) as u8; // G
                data[o + 2] = 128; // R
                data[o + 3] = 255;
            }
        }
        Frame {
            width: w,
            height: h,
            stride: w * 4,
            data,
        }
    }

    fn mean_abs_diff(a: &Frame, b: &Frame) -> f64 {
        let mut sum = 0u64;
        let mut n = 0u64;
        for (pa, pb) in a.data.chunks_exact(4).zip(b.data.chunks_exact(4)) {
            for c in 0..3 {
                sum += (pa[c] as i32 - pb[c] as i32).unsigned_abs() as u64;
                n += 1;
            }
        }
        sum as f64 / n as f64
    }

    #[test]
    fn encode_then_decode_recovers_the_frame() {
        let frame = gradient_frame(64, 64);
        let mut enc = H264Encoder::new(4_000_000, 30.0).expect("encoder");
        let mut dec = H264Decoder::new().expect("decoder");

        // Feed a few frames; the decoder may buffer before emitting the first.
        let mut decoded: Option<Frame> = None;
        for i in 0..3 {
            let e = enc.encode(&frame, i == 0).expect("encode");
            assert!(!e.data.is_empty(), "frame {i} produced no data");
            if i == 0 {
                assert!(e.key_frame, "first frame should be a key frame");
            }
            if let Some(out) = dec.decode(&e.data).expect("decode") {
                decoded = Some(out);
            }
        }

        let out = decoded.expect("decoder produced a frame");
        assert_eq!(out.width, 64);
        assert_eq!(out.height, 64);
        let mad = mean_abs_diff(&frame, &out);
        assert!(mad < 15.0, "round-trip mean abs diff too high: {mad:.1}");
    }
}
