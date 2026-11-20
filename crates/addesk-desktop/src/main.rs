//! ADdesk desktop app for Windows and Linux.
//!
//! Phase 1, task 3: a window that shows a [`Frame`] scaled to fit, and a local
//! loopback mode that runs the whole video pipeline in one process —
//! capture -> H.264 encode -> H.264 decode -> display — so the picture on
//! screen is what a remote viewer would actually see, not the raw capture.
//!
//! Run it with:
//!   `cargo run -p addesk-desktop --release` (defaults to loopback)
//!   `cargo run -p addesk-desktop --release -- loopback`

// The window is defined in `ui/main.slint` and compiled by `build.rs`.
slint::include_modules!();

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mode = std::env::args().nth(1).unwrap_or_else(|| "loopback".to_string());
    match mode.as_str() {
        "loopback" => run_loopback_app(),
        "snapshot" => {
            // One capture->encode->decode cycle written to a PNG, for verifying
            // the exact picture the loopback window draws, without a display.
            let path = std::env::args()
                .nth(2)
                .unwrap_or_else(|| "loopback-snapshot.png".to_string());
            run_snapshot(&path)
        }
        "info" => {
            println!(
                "ADdesk {} (protocol {})",
                env!("CARGO_PKG_VERSION"),
                addesk_core::proto::PROTOCOL_VERSION
            );
            Ok(())
        }
        other => {
            eprintln!("unknown mode `{other}`. try: loopback | snapshot [path] | info");
            std::process::exit(2);
        }
    }
}

#[cfg(windows)]
fn run_loopback_app() -> Result<(), Box<dyn std::error::Error>> {
    let ui = MainWindow::new()?;
    let weak = ui.as_weak();

    // The pipeline runs off the UI thread and posts finished frames back to it.
    std::thread::Builder::new()
        .name("loopback".to_string())
        .spawn(move || {
            if let Err(e) = loopback_worker(&weak) {
                let msg = format!("pipeline stopped: {e}");
                eprintln!("{msg}");
                let _ = weak.upgrade_in_event_loop(move |ui| ui.set_stats(msg.into()));
            }
        })?;

    ui.run()?;
    Ok(())
}

/// Captures, encodes, decodes and displays frames until the window closes.
#[cfg(windows)]
fn loopback_worker(weak: &slint::Weak<MainWindow>) -> Result<(), Box<dyn std::error::Error>> {
    use addesk_capture::{CaptureError, DxgiCapturer, ScreenCapturer};
    use addesk_codec::{H264Decoder, H264Encoder, VideoDecoder, VideoEncoder};
    use std::time::{Duration, Instant};

    let mut capturer = DxgiCapturer::new()?;
    let mut encoder = H264Encoder::new(12_000_000, 60.0)?;
    let mut decoder = H264Decoder::new()?;

    // The next encoded frame must be a key frame: true at the start and again
    // whenever capture is lost and the capturer (and decoder reference) resync.
    let mut need_key = true;
    // The first Desktop Duplication frame is blank; skip it so the first thing
    // shown is real content (and the first *encoded* frame is a real key frame).
    let mut skip_first = true;

    // Rolling statistics over a short window.
    let mut win_start = Instant::now();
    let mut win_frames = 0u32;
    let mut enc_sum = Duration::ZERO;
    let mut dec_sum = Duration::ZERO;
    let mut stats_line = String::from("starting…");

    loop {
        let frame = match capturer.next_frame(Duration::from_millis(100)) {
            Ok(f) => f,
            Err(CaptureError::Timeout) => continue, // screen still; keep last frame
            Err(CaptureError::AccessLost) => {
                capturer = DxgiCapturer::new()?;
                need_key = true;
                continue;
            }
            Err(e) => return Err(e.into()),
        };

        if skip_first {
            skip_first = false;
            continue;
        }

        let t0 = Instant::now();
        let encoded = encoder.encode(&frame, need_key)?;
        need_key = false;
        let t1 = Instant::now();

        let decoded = match decoder.decode(&encoded.data)? {
            Some(d) => d,
            None => continue, // decoder needs more data before its first output
        };
        // Build the pixel buffer here (it is Send); the Slint `Image` is not Send,
        // so it is constructed on the UI thread inside the closure below.
        let buf = bgra_frame_to_rgba_buffer(&decoded);
        let t2 = Instant::now();

        enc_sum += t1 - t0;
        dec_sum += t2 - t1;
        win_frames += 1;

        let elapsed = win_start.elapsed();
        if elapsed >= Duration::from_millis(500) {
            let fps = win_frames as f64 / elapsed.as_secs_f64();
            let enc_ms = enc_sum.as_secs_f64() * 1000.0 / win_frames as f64;
            let dec_ms = dec_sum.as_secs_f64() * 1000.0 / win_frames as f64;
            let last_kb = encoded.data.len() as f64 / 1024.0; // rough size gauge
            stats_line = format!(
                "{w}x{h}   {fps:.0} fps   encode {enc_ms:.1} ms   decode+draw {dec_ms:.1} ms   last frame {last_kb:.1} KB",
                w = decoded.width,
                h = decoded.height,
            );
            win_start = Instant::now();
            win_frames = 0;
            enc_sum = Duration::ZERO;
            dec_sum = Duration::ZERO;
        }

        let line = stats_line.clone();
        // If the event loop is gone (window closed), stop the pipeline.
        if weak
            .upgrade_in_event_loop(move |ui| {
                ui.set_frame(slint::Image::from_rgba8(buf));
                ui.set_stats(line.into());
            })
            .is_err()
        {
            break;
        }
    }
    Ok(())
}

/// Converts a decoded BGRA [`Frame`] into a Slint RGBA pixel buffer.
///
/// Returns the buffer (which is `Send`) rather than a `slint::Image` (which is
/// not), so it can be moved to the UI thread and turned into an image there.
#[cfg(windows)]
fn bgra_frame_to_rgba_buffer(
    frame: &addesk_capture::Frame,
) -> slint::SharedPixelBuffer<slint::Rgba8Pixel> {
    use slint::{Rgba8Pixel, SharedPixelBuffer};

    let w = frame.width as usize;
    let h = frame.height as usize;
    let stride = frame.stride as usize;
    let mut buf = SharedPixelBuffer::<Rgba8Pixel>::new(frame.width, frame.height);
    let dst = buf.make_mut_bytes();

    for y in 0..h {
        let src_row = &frame.data[y * stride..y * stride + w * 4];
        let dst_row = &mut dst[y * w * 4..y * w * 4 + w * 4];
        for (d, s) in dst_row.chunks_exact_mut(4).zip(src_row.chunks_exact(4)) {
            d[0] = s[2]; // R <- R (source is BGRA)
            d[1] = s[1]; // G
            d[2] = s[0]; // B <- B
            d[3] = 255; // opaque
        }
    }
    buf
}

/// Runs one capture -> encode -> decode cycle and writes the decoded frame to a
/// PNG. This is the exact buffer the loopback window renders, so it verifies the
/// whole pipeline (including the BGRA->RGBA step) without needing a display.
#[cfg(windows)]
fn run_snapshot(path: &str) -> Result<(), Box<dyn std::error::Error>> {
    use addesk_capture::{CaptureError, DxgiCapturer, ScreenCapturer};
    use addesk_codec::{H264Decoder, H264Encoder, VideoDecoder, VideoEncoder};
    use std::time::{Duration, Instant};

    let mut capturer = DxgiCapturer::new()?;
    let mut encoder = H264Encoder::new(12_000_000, 60.0)?;
    let mut decoder = H264Decoder::new()?;

    // DXGI yields only changed frames and its first frame is blank, so skip the
    // first and keep feeding frames until the decoder emits one.
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut skip_first = true;
    let mut need_key = true;
    let mut decoded = None;
    while Instant::now() < deadline && decoded.is_none() {
        match capturer.next_frame(Duration::from_millis(200)) {
            Ok(frame) => {
                if skip_first {
                    skip_first = false;
                    continue;
                }
                let e = encoder.encode(&frame, need_key)?;
                need_key = false;
                decoded = decoder.decode(&e.data)?;
            }
            Err(CaptureError::Timeout) => continue,
            Err(CaptureError::AccessLost) => {
                capturer = DxgiCapturer::new()?;
                need_key = true;
            }
            Err(e) => return Err(e.into()),
        }
    }

    let frame = decoded.ok_or("no frame decoded within 5s (is the screen perfectly still?)")?;
    let buf = bgra_frame_to_rgba_buffer(&frame);
    image::save_buffer(
        path,
        buf.as_bytes(),
        frame.width,
        frame.height,
        image::ExtendedColorType::Rgba8,
    )?;
    println!(
        "snapshot: wrote {}x{} decoded frame to {path}",
        frame.width, frame.height
    );
    Ok(())
}

#[cfg(not(windows))]
fn run_loopback_app() -> Result<(), Box<dyn std::error::Error>> {
    eprintln!("loopback needs the Windows DXGI capturer; not available on this platform yet");
    std::process::exit(1);
}

#[cfg(not(windows))]
fn run_snapshot(_path: &str) -> Result<(), Box<dyn std::error::Error>> {
    eprintln!("snapshot needs the Windows DXGI capturer; not available on this platform yet");
    std::process::exit(1);
}
