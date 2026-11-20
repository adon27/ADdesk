//! Capture + encode benchmark. Captures one real screen frame, then measures
//! steady-state H.264 encode cost (colour conversion + encode) over many
//! frames, applying a small change each frame so the encoder does real work.
//! Run in release for meaningful numbers:
//!
//! `cargo run -p addesk-codec --example encode_bench --release`

#[cfg(windows)]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    use addesk_capture::{CaptureError, DxgiCapturer, Frame, ScreenCapturer};
    use addesk_codec::{H264Encoder, VideoEncoder};
    use std::time::{Duration, Instant};

    // Grab one real frame (retry briefly; DXGI only yields changed frames).
    let mut capturer = DxgiCapturer::new()?;
    let grab_deadline = Instant::now() + Duration::from_secs(3);
    let mut frame: Option<Frame> = None;
    while Instant::now() < grab_deadline {
        match capturer.next_frame(Duration::from_millis(200)) {
            Ok(f) => {
                frame = Some(f);
                break;
            }
            Err(CaptureError::Timeout) => {}
            Err(CaptureError::AccessLost) => capturer = capturer.recreate()?,
            Err(e) => return Err(e.into()),
        }
    }
    // If the screen was still (DXGI yields only changed frames), fall back to a
    // synthetic 1920x1080 frame so the benchmark always runs at a known size.
    let mut frame = match frame {
        Some(f) => {
            println!("benchmarking on a live {}x{} capture", f.width, f.height);
            f
        }
        None => {
            println!("no screen change captured; benchmarking on a synthetic 1920x1080 frame");
            synthetic_1080p()
        }
    };

    let mut encoder = H264Encoder::new(8_000_000, 30.0)?;

    // Warm-up: first encode initialises OpenH264 and is not counted.
    let _ = encoder.encode(&frame, true)?;

    use addesk_codec::i420::I420Buffer;

    let iterations = 120u32;
    let mut total_bytes: u64 = 0;
    let mut total_time = Duration::ZERO; // conversion + encode
    let mut conv_time = Duration::ZERO; // conversion only
    let mut worst = Duration::ZERO;
    let band = (frame.width * 4) as usize * (frame.height as usize / 20); // ~5% of rows

    for i in 0..iterations {
        // Force a real change each frame: flip a band of the image.
        let fill = if i % 2 == 0 { 0u8 } else { 255u8 };
        for b in &mut frame.data[..band] {
            *b = fill;
        }

        // Measure the colour conversion on its own...
        let c = Instant::now();
        let _ = I420Buffer::from_bgra(&frame);
        conv_time += c.elapsed();

        // ...and the full encode (which does its own conversion internally).
        let t = Instant::now();
        let encoded = encoder.encode(&frame, false)?;
        let dt = t.elapsed();

        total_bytes += encoded.data.len() as u64;
        total_time += dt;
        worst = worst.max(dt);
    }

    let total_ms = total_time.as_secs_f64() * 1000.0 / iterations as f64;
    let conv_ms = conv_time.as_secs_f64() * 1000.0 / iterations as f64;
    let encode_ms = total_ms - conv_ms;
    let worst_ms = worst.as_secs_f64() * 1000.0;
    let bytes_per_frame = total_bytes as f64 / iterations as f64;
    let mbps_at_30 = bytes_per_frame * 8.0 * 30.0 / 1_000_000.0;

    println!("frames encoded:   {iterations}");
    println!("per frame:        {total_ms:.2} ms total ({worst_ms:.2} ms worst)");
    println!("  BGRA->I420:     {conv_ms:.2} ms");
    println!("  H.264 encode:   {encode_ms:.2} ms");
    println!(
        "output:           {:.1} KB/frame -> {:.1} Mbps at 30 fps",
        bytes_per_frame / 1024.0,
        mbps_at_30
    );
    if total_ms > 15.0 {
        println!("note: over the 15 ms/frame target at this size — later tasks add a hardware encoder and can scale down or cap the frame rate");
    }
    Ok(())
}

#[cfg(windows)]
fn synthetic_1080p() -> addesk_capture::Frame {
    let (w, h) = (1920u32, 1080u32);
    let mut data = vec![0u8; (w * h * 4) as usize];
    for y in 0..h {
        for x in 0..w {
            let o = ((y * w + x) * 4) as usize;
            // Desktop-like content: smooth gradients with a few solid blocks,
            // which is what the encoder actually sees in use (not noise).
            let block = ((x / 240) + (y / 135)) % 2 == 0;
            let base = if block { 40 } else { 220 };
            data[o] = base; // B
            data[o + 1] = (x * 180 / w) as u8; // G gradient
            data[o + 2] = (y * 180 / h) as u8; // R gradient
            data[o + 3] = 255;
        }
    }
    addesk_capture::Frame {
        width: w,
        height: h,
        stride: w * 4,
        data,
    }
}

#[cfg(not(windows))]
fn main() {
    eprintln!("encode_bench: needs the Windows DXGI capturer");
    std::process::exit(1);
}
