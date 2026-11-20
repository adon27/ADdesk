//! Viewer-side cost at a real screen size: H.264 decode vs. the I420 -> BGRA
//! colour conversion, plus the host-side encode for comparison, all on a
//! synthetic 2560x1440 frame with a moving region (no capture needed).
//!
//! `cargo run -p addesk-codec --example decode_bench --release [width height]`
//!
//! - `ADDESK_BENCH=full`: a 1280x720 region changes every pixel every frame
//!   (like the latency probe's motion phase) instead of a narrow moving bar.
//! - `ADDESK_ENC_THREADS=n`: OpenH264 worker threads (default 1).
//! - `ADDESK_CONV_THREADS=n`: colour-conversion threads (default: CPUs, max 8).

use std::time::{Duration, Instant};

use addesk_capture::Frame;
use addesk_codec::i420::{i420_planes_to_bgra, I420Buffer};
use addesk_codec::{H264Decoder, H264Encoder, VideoDecoder, VideoEncoder};

fn frame(w: u32, h: u32, t: u32) -> Frame {
    let full_motion = std::env::var("ADDESK_BENCH").is_ok_and(|v| v == "full");
    let mut data = vec![0u8; (w * h * 4) as usize];
    for y in 0..h {
        for x in 0..w {
            let o = ((y * w + x) * 4) as usize;
            // Like the latency probe's motion phase: a 1280x720 region whose
            // every pixel changes each frame (a rotating gradient).
            if full_motion && (160..1440).contains(&x) && (160..880).contains(&y) {
                let a = (t as f32 * 3.0).to_radians();
                let d = ((x as f32) * a.cos() + (y as f32) * a.sin()) / 6.0;
                let v = ((d.sin() * 0.5 + 0.5) * 220.0) as u8;
                data[o] = 255;
                data[o + 1] = v / 2;
                data[o + 2] = v / 4;
                data[o + 3] = 255;
                continue;
            }
            // Desktop-like: flat panels with gradients, plus a moving bar.
            let panel = ((x / 320) + (y / 180)) % 2 == 0;
            let base = if panel { 32 } else { 210 };
            let bar = (x + t * 24) % w < 120;
            data[o] = if bar { 255 } else { base };
            data[o + 1] = (x * 200 / w) as u8;
            data[o + 2] = (y * 200 / h) as u8;
            data[o + 3] = 255;
        }
    }
    Frame { width: w, height: h, stride: w * 4, data }
}

fn ms(d: Duration, n: u32) -> f64 {
    d.as_secs_f64() * 1000.0 / n as f64
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().collect();
    let (w, h) = if args.len() >= 3 {
        (args[1].parse()?, args[2].parse()?)
    } else {
        (2560, 1440)
    };
    const N: u32 = 60;

    let frames: Vec<Frame> = (0..N).map(|t| frame(w, h, t)).collect();
    let threads: u16 = std::env::var("ADDESK_ENC_THREADS").ok().and_then(|s| s.parse().ok()).unwrap_or(1);
    println!("encoder threads: {threads}");
    let mut enc = H264Encoder::with_threads(12_000_000, 60.0, threads)?;
    let mut encoded = Vec::new();
    let mut enc_time = Duration::ZERO;
    let mut enc_bytes = 0usize;
    for (i, f) in frames.iter().enumerate() {
        let t = Instant::now();
        let e = enc.encode(f, i == 0)?;
        if i > 0 {
            enc_time += t.elapsed();
            enc_bytes += e.data.len();
        }
        encoded.push(e.data);
    }
    println!(
        "encoded size             {:6.1} KB/frame",
        enc_bytes as f64 / 1024.0 / (N - 1) as f64
    );

    // Full decode (decode + conversion) as the viewer does today.
    let mut dec = H264Decoder::new()?;
    let mut full = Duration::ZERO;
    let mut decoded = 0;
    for (i, e) in encoded.iter().enumerate() {
        let t = Instant::now();
        let out = dec.decode(e)?;
        if i > 0 {
            full += t.elapsed();
        }
        if out.is_some() {
            decoded += 1;
        }
    }

    // Conversion alone, on planes of the same size.
    let yuv = I420Buffer::from_bgra(&frames[1]);
    let t = Instant::now();
    for _ in 0..N {
        let _ = i420_planes_to_bgra(
            yuv.width,
            yuv.height,
            yuv.y_plane(),
            yuv.u_plane(),
            yuv.v_plane(),
            yuv.width as usize,
            yuv.chroma_width() as usize,
            yuv.chroma_width() as usize,
        );
    }
    let conv = t.elapsed();

    // BGRA -> I420 alone (the host's share of encode).
    let t = Instant::now();
    for f in &frames {
        let _ = I420Buffer::from_bgra(f);
    }
    let fwd = t.elapsed();

    let full_ms = ms(full, N - 1);
    let conv_ms = ms(conv, N);
    println!("{w}x{h}, {N} frames, {decoded} decoded");
    println!("host   encode total      {:6.1} ms/frame", ms(enc_time, N - 1));
    println!("         BGRA->I420      {:6.1} ms/frame", ms(fwd, N));
    println!("viewer decode total      {full_ms:6.1} ms/frame");
    println!("         H.264 decode    {:6.1} ms/frame", full_ms - conv_ms);
    println!("         I420->BGRA      {conv_ms:6.1} ms/frame");
    Ok(())
}
