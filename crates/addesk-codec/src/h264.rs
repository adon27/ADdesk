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
            // Debug, not Display: openh264's Display prints nothing for some
            // errors, which once left an empty line in the host's log.
            CodecError::OpenH264(e) => write!(f, "openh264: {e:?}"),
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
    max_fps: f32,
    threads: u16,
    /// OpenH264 initializes on its first frame; until then runtime options
    /// such as the bitrate cannot be set on it.
    started: bool,
}

fn make_encoder(bitrate_bps: u32, max_fps: f32, threads: u16) -> Result<Encoder, CodecError> {
    let config = EncoderConfig::new()
        .usage_type(UsageType::ScreenContentRealTime)
        .rate_control_mode(RateControlMode::Bitrate)
        .set_bitrate_bps(bitrate_bps)
        .max_frame_rate(max_fps)
        .enable_skip_frame(false)
        .set_multiple_thread_idc(threads);
    Ok(Encoder::with_api_config(OpenH264API::from_source(), config)?)
}

impl H264Encoder {
    /// Creates an encoder at the given target bitrate (bits per second) and
    /// maximum frame rate.
    pub fn new(target_bitrate_bps: u32, max_fps: f32) -> Result<Self, CodecError> {
        Self::with_threads(target_bitrate_bps, max_fps, 1)
    }

    /// Like [`new`](Self::new), with OpenH264's own worker threads (`0` lets
    /// OpenH264 decide). More threads split each frame into slices.
    pub fn with_threads(target_bitrate_bps: u32, max_fps: f32, threads: u16) -> Result<Self, CodecError> {
        Ok(Self {
            inner: make_encoder(target_bitrate_bps, max_fps, threads)?,
            max_fps,
            threads,
            started: false,
        })
    }

    /// Changes the target bitrate (bits per second) from the next frame on.
    ///
    /// Used to follow the network's bandwidth estimate, and to send one sharp
    /// frame when the screen goes still. Before the first frame OpenH264 rejects
    /// runtime options, so then the encoder is simply rebuilt at the new rate
    /// (nothing has been encoded yet, so nothing is lost).
    pub fn set_bitrate(&mut self, bitrate_bps: u32) -> Result<(), CodecError> {
        use openh264_sys2::{TagBitrateInfo, ENCODER_OPTION_BITRATE, SPATIAL_LAYER_ALL};
        if !self.started {
            self.inner = make_encoder(bitrate_bps, self.max_fps, self.threads)?;
            return Ok(());
        }
        let mut info = TagBitrateInfo {
            iLayer: SPATIAL_LAYER_ALL,
            iBitrate: bitrate_bps.min(i32::MAX as u32) as i32,
        };
        // SAFETY: SetOption(ENCODER_OPTION_BITRATE) reads one TagBitrateInfo.
        let rc = unsafe {
            self.inner
                .raw_api()
                .set_option(ENCODER_OPTION_BITRATE, (&mut info as *mut TagBitrateInfo).cast())
        };
        if rc == 0 {
            Ok(())
        } else {
            Err(CodecError::OpenH264(openh264::Error::msg("SetOption(BITRATE) failed")))
        }
    }

    /// Asks for the next encoded frame to be a key frame.
    pub fn force_key_frame(&mut self) {
        self.inner.force_intra_frame();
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
        self.started = true;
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

    /// A frame with fine, text-like detail: hard for a low-bitrate first pass.
    fn detailed_frame(w: u32, h: u32) -> Frame {
        let mut data = vec![0u8; (w * h * 4) as usize];
        let mut seed = 12345u32;
        for y in 0..h {
            for x in 0..w {
                seed = seed.wrapping_mul(1_103_515_245).wrapping_add(12345);
                let o = ((y * w + x) * 4) as usize;
                // Thin dark strokes on a light background, like text.
                let ink = (x % 7 == 0 || y % 9 == 0) && (seed >> 16) % 3 != 0;
                // Grey (R=G=B), so 4:2:0 chroma subsampling loses nothing and
                // the error measures the encoder, not the colour format.
                let v = if ink { 20 } else { 230 };
                data[o] = v;
                data[o + 1] = v;
                data[o + 2] = v;
                data[o + 3] = 255;
            }
        }
        Frame { width: w, height: h, stride: w * 4, data }
    }

    /// Encodes `frame` once with the given settings and returns the decoded
    /// error (mean abs diff) of the last decodable frame.
    fn passes(enc: &mut H264Encoder, dec: &mut H264Decoder, frame: &Frame, n: usize, key_first: bool) -> f64 {
        let mut last = f64::NAN;
        for i in 0..n {
            let e = enc.encode(frame, key_first && i == 0).expect("encode");
            if let Some(out) = dec.decode(&e.data).expect("decode") {
                last = mean_abs_diff(frame, &out);
            }
        }
        last
    }

    /// Finding (task 6.3): just re-encoding an unchanged picture barely
    /// sharpens it — OpenH264 mostly codes skip blocks. Kept as a record of why
    /// the host does not rely on it.
    #[test]
    fn re_encoding_a_still_frame_barely_sharpens_it() {
        let frame = detailed_frame(320, 240);
        let mut enc = H264Encoder::new(150_000, 30.0).expect("encoder");
        let mut dec = H264Decoder::new().expect("decoder");
        let first = passes(&mut enc, &mut dec, &frame, 1, true);
        let after = passes(&mut enc, &mut dec, &frame, 7, false);
        assert!(after <= first, "re-encoding made it worse: {first:.2} -> {after:.2}");
        assert!(after > first * 0.8, "re-encoding now sharpens a lot ({first:.2} -> {after:.2}); revisit the host's still-frame logic");
    }

    /// Exploration helper (ignored): prints the first-key-frame error for fresh
    /// encoders at several bitrates, and for a boosted one. Run with
    /// `cargo test -p addesk-codec --release -- --ignored --nocapture explore`.
    #[test]
    #[ignore]
    fn explore_bitrate_vs_quality() {
        let frame = detailed_frame(320, 240);
        for bps in [150_000u32, 600_000, 1_200_000, 5_000_000, 20_000_000] {
            let mut enc = H264Encoder::new(bps, 30.0).unwrap();
            let mut dec = H264Decoder::new().unwrap();
            let one = passes(&mut enc, &mut dec, &frame, 1, true);
            println!("fresh {bps:>9} bps: first key frame mad {one:.2}");
        }
        for boost in [8u32, 30, 130] {
            let mut enc = H264Encoder::new(150_000, 30.0).unwrap();
            let mut dec = H264Decoder::new().unwrap();
            let first = passes(&mut enc, &mut dec, &frame, 1, true);
            enc.set_bitrate(150_000 * boost).unwrap();
            enc.force_key_frame();
            let k1 = passes(&mut enc, &mut dec, &frame, 1, false);
            enc.force_key_frame();
            let k2 = passes(&mut enc, &mut dec, &frame, 1, false);
            println!("boost x{boost:>3}: first {first:.2} -> key1 {k1:.2} -> key2 {k2:.2}");
        }
    }

    /// The host may learn a new bandwidth estimate before it has encoded
    /// anything (capture refused at startup while a viewer is already
    /// connected). Changing the bitrate then must work, and must take effect.
    #[test]
    fn set_bitrate_before_the_first_frame_works() {
        let mut enc = H264Encoder::new(150_000, 30.0).expect("encoder");
        enc.set_bitrate(4_500_000).expect("set_bitrate before any frame");
        let mut dec = H264Decoder::new().expect("decoder");
        let frame = detailed_frame(320, 240);
        let fresh = passes(&mut H264Encoder::new(4_500_000, 30.0).unwrap(), &mut H264Decoder::new().unwrap(), &frame, 1, true);
        let changed = passes(&mut enc, &mut dec, &frame, 1, true);
        assert!(
            (changed - fresh).abs() < 0.5,
            "bitrate set before the first frame was ignored: {changed:.2} vs {fresh:.2}"
        );
    }

    /// What the host does instead when the screen goes still: raise the bitrate
    /// a lot for one key frame, then drop it back. That frame is much sharper.
    /// (Rate control reacts slowly to a runtime change: an 8x boost only gave
    /// 6.93 -> 5.59 here, while 30x reaches the encoder's best, ~2.67, the same
    /// as a fresh encoder at a high rate. See `explore_bitrate_vs_quality`.)
    #[test]
    fn a_high_bitrate_key_frame_sharpens_a_still_frame() {
        let frame = detailed_frame(320, 240);
        let mut enc = H264Encoder::new(150_000, 30.0).expect("encoder");
        let mut dec = H264Decoder::new().expect("decoder");
        let first = passes(&mut enc, &mut dec, &frame, 1, true);

        enc.set_bitrate(150_000 * 30).expect("raise bitrate");
        enc.force_key_frame();
        let sharp = passes(&mut enc, &mut dec, &frame, 1, false);
        enc.set_bitrate(150_000).expect("restore bitrate");

        assert!(
            sharp < first * 0.6,
            "high-bitrate key frame did not sharpen: first mad {first:.2}, sharp mad {sharp:.2}"
        );
    }
}
