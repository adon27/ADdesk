//! Capture benchmark: measures frames per second from the screen capturer and
//! saves the first captured frame as a PNG so the capture can be eyeballed.
//!
//! Usage: `cargo run -p addesk-capture --example capture_bench [output.png]`

#[cfg(windows)]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    use addesk_capture::{CaptureError, DxgiCapturer, Frame, ScreenCapturer};
    use std::path::PathBuf;
    use std::time::{Duration, Instant};

    let out = std::env::args()
        .nth(1)
        .map(PathBuf::from)
        .unwrap_or_else(|| std::env::temp_dir().join("addesk_capture_sample.png"));

    let mut capturer = DxgiCapturer::new()?;

    let duration = Duration::from_secs(3);
    let mut frames: u32 = 0;
    // Keep the most recent frame. The very first frame from Desktop Duplication
    // is often blank (it arrives before the first real desktop update), so the
    // latest frame is the representative one to save.
    let mut latest: Option<Frame> = None;
    let start = Instant::now();
    while start.elapsed() < duration {
        match capturer.next_frame(Duration::from_millis(100)) {
            Ok(frame) => {
                latest = Some(frame);
                frames += 1;
            }
            Err(CaptureError::Timeout) => {}
            Err(CaptureError::AccessLost) => {
                capturer = DxgiCapturer::new()?;
            }
            Err(e) => return Err(e.into()),
        }
    }
    let secs = start.elapsed().as_secs_f64();
    println!(
        "captured {frames} changed frames in {secs:.1}s = {:.1} fps",
        frames as f64 / secs
    );
    println!("note: DXGI only reports CHANGED frames, so a still screen shows a low number");

    match latest {
        Some(frame) => {
            // BGRA (from DXGI) -> RGBA (for PNG). Desktop Duplication leaves the
            // alpha byte at 0, which would make the whole image transparent, so
            // force it opaque.
            let mut rgba = frame.data.clone();
            for px in rgba.chunks_exact_mut(4) {
                px.swap(0, 2);
                px[3] = 255;
            }
            image::save_buffer(
                &out,
                &rgba,
                frame.width,
                frame.height,
                image::ExtendedColorType::Rgba8,
            )?;
            println!(
                "saved {}x{} frame to {}",
                frame.width,
                frame.height,
                out.display()
            );
        }
        None => println!("no frame captured (screen was completely still for 3s)"),
    }
    Ok(())
}

#[cfg(not(windows))]
fn main() {
    eprintln!("capture_bench: the DXGI capturer is Windows-only");
    std::process::exit(1);
}
