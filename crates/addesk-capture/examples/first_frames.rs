//! Diagnostic: what does a fresh Desktop Duplication hand back first?
//!
//! Opens a capturer and makes a few acquire calls, printing what each one
//! returned and how long it took. Run with `ADDESK_CAPTURE_DEBUG=1` to also see
//! DXGI's frame info (present time, accumulated frames, whether the image is
//! blank), including for pointer-only updates.
//!
//! `ADDESK_CAPTURE_DEBUG=1 cargo run -p addesk-capture --example first_frames --release`

#[cfg(windows)]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    use addesk_capture::{grab_screen_gdi, make_process_dpi_aware, CaptureError, DxgiCapturer, ScreenCapturer};
    use std::time::{Duration, Instant};

    make_process_dpi_aware();
    let start = Instant::now();
    let mut capturer = DxgiCapturer::new()?;
    let (w, h) = capturer.size();
    println!("opened {w}x{h} in {:?}", start.elapsed());

    // The GDI grab used for a session's first picture, compared with the next
    // real DXGI frame: same size, and nearly the same pixels (only whatever
    // changed in between should differ).
    let t = Instant::now();
    let gdi = grab_screen_gdi(w, h)?;
    println!("gdi grab {}x{} in {:?}", gdi.width, gdi.height, t.elapsed());
    let dxgi = loop {
        match capturer.next_frame(Duration::from_millis(2000)) {
            Ok(f) => break Some(f),
            Err(CaptureError::Timeout) => {
                println!("(no DXGI change within 2 s: the screen is still)");
                break None;
            }
            Err(e) => return Err(e.into()),
        }
    };
    if let Some(d) = dxgi {
        assert_eq!((d.width, d.height), (gdi.width, gdi.height), "size mismatch");
        let (mut sum, mut same) = (0u64, 0usize);
        for (a, b) in gdi.data.chunks_exact(4).zip(d.data.chunks_exact(4)) {
            let diff: u32 = (0..3).map(|c| (a[c] as i32 - b[c] as i32).unsigned_abs()).sum();
            sum += diff as u64;
            if diff == 0 {
                same += 1;
            }
        }
        let px = gdi.data.len() / 4;
        println!(
            "gdi vs next dxgi frame: {:.2}% pixels identical, mean abs diff {:.3} per pixel",
            same as f64 * 100.0 / px as f64,
            sum as f64 / px as f64
        );
    }
    println!("--- first acquires on a fresh capturer ---");
    // Only one duplication of an output may exist at a time in a process:
    // the old one must be dropped before a new one is created.
    drop(capturer);
    let mut capturer = DxgiCapturer::new()?;
    for i in 1..=8 {
        let t = Instant::now();
        let result = capturer.next_frame(Duration::from_millis(250));
        let took = t.elapsed();
        match result {
            Ok(f) => {
                let nonzero = f.data.chunks_exact(4).filter(|p| p[0] | p[1] | p[2] != 0).count();
                println!(
                    "call {i}: frame {}x{} after {took:?}, {:.1}% non-black",
                    f.width,
                    f.height,
                    nonzero as f64 * 100.0 / (f.data.len() / 4) as f64
                );
            }
            Err(CaptureError::Timeout) => println!("call {i}: no new frame after {took:?}"),
            Err(e) => println!("call {i}: error {e}"),
        }
    }
    Ok(())
}

#[cfg(not(windows))]
fn main() {
    eprintln!("first_frames: needs the Windows DXGI capturer");
}
