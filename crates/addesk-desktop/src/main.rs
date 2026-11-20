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

mod bitrate;
mod stats;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Physical pixels everywhere (capture, the GDI grab, cursor positions), also
    // on scaled displays, and before any window library sets its own default.
    #[cfg(windows)]
    addesk_capture::make_process_dpi_aware();
    // 1 ms timers before any thread starts (the transport also asks for them).
    addesk_core::transport::use_1ms_timers();

    // Diagnostics: RUST_LOG=str0m::bwe=trace (for example) prints the WebRTC
    // stack's own reasoning to stderr. Off unless RUST_LOG is set.
    if std::env::var_os("RUST_LOG").is_some() {
        let _ = tracing_subscriber::fmt()
            .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
            .with_writer(std::io::stderr)
            .with_ansi(false)
            .try_init();
    }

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
        "host" => run_host_app(),
        "view" => {
            let Some(ip_arg) = std::env::args().nth(2) else {
                eprintln!("usage: addesk-desktop view <host-ip>");
                std::process::exit(2);
            };
            let ip: std::net::IpAddr = match ip_arg.parse() {
                Ok(ip) => ip,
                Err(_) => {
                    eprintln!("not a valid IP address: {ip_arg}");
                    std::process::exit(2);
                }
            };
            run_view_app(ip)
        }
        "view-snapshot" => {
            // Connect as a viewer, save the first decoded frame to a PNG, exit.
            // Headless proof that the host->WebRTC->viewer path delivers a real
            // picture, without needing a visible window.
            let Some(ip_arg) = std::env::args().nth(2) else {
                eprintln!("usage: addesk-desktop view-snapshot <host-ip> [path]");
                std::process::exit(2);
            };
            let ip: std::net::IpAddr = match ip_arg.parse() {
                Ok(ip) => ip,
                Err(_) => {
                    eprintln!("not a valid IP address: {ip_arg}");
                    std::process::exit(2);
                }
            };
            let path = std::env::args()
                .nth(3)
                .unwrap_or_else(|| "view-snapshot.png".to_string());
            run_view_snapshot(ip, &path)
        }
        "inject-selftest" => run_inject_selftest(),
        "latency-probe" => {
            // Measures click-to-picture latency and frame rate against a host.
            // Run the host on the same PC (see run_latency_probe).
            let ip_arg = std::env::args().nth(2).unwrap_or_else(|| local_ipv4().to_string());
            let ip: std::net::IpAddr = match ip_arg.parse() {
                Ok(ip) => ip,
                Err(_) => {
                    eprintln!("not a valid IP address: {ip_arg}");
                    std::process::exit(2);
                }
            };
            run_latency_probe(ip)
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
            eprintln!(
                "unknown mode `{other}`. try: loopback | host | view <ip> | snapshot [path] | info"
            );
            std::process::exit(2);
        }
    }
}

/// The fixed TCP port the host listens on for signaling in phase 1.
const SIGNALING_PORT: u16 = 9000;

/// Best-effort discovery of this machine's primary LAN IPv4 address. Opens a UDP
/// socket "towards" a public address (no packet is sent) and reads back the
/// local address the OS would route from. Falls back to loopback.
fn local_ipv4() -> std::net::IpAddr {
    use std::net::{IpAddr, Ipv4Addr, UdpSocket};
    if let Ok(sock) = UdpSocket::bind("0.0.0.0:0") {
        if sock.connect("8.8.8.8:80").is_ok() {
            if let Ok(addr) = sock.local_addr() {
                return addr.ip();
            }
        }
    }
    IpAddr::V4(Ipv4Addr::LOCALHOST)
}

#[cfg(windows)]
fn run_loopback_app() -> Result<(), Box<dyn std::error::Error>> {
    let ui = MainWindow::new()?;
    ui.set_window_title("ADdesk — local loopback".into());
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
    // DXGI only reports changes, so the first picture comes from a GDI grab;
    // otherwise a still screen would show nothing.
    let mut pending = Some(initial_frame(&capturer)?);

    // Rolling statistics over a short window.
    let mut win_start = Instant::now();
    let mut win_frames = 0u32;
    let mut enc_sum = Duration::ZERO;
    let mut dec_sum = Duration::ZERO;
    let mut stats_line = String::from("starting…");

    loop {
        let frame = match pending.take() {
            Some(f) => f,
            None => match capturer.next_frame(Duration::from_millis(100)) {
                Ok(f) => f,
                Err(CaptureError::Timeout) => continue, // screen still; keep last frame
                Err(CaptureError::AccessLost) => {
                    capturer = capturer.recreate()?;
                    need_key = true;
                    pending = Some(initial_frame(&capturer)?);
                    continue;
                }
                Err(e) => return Err(e.into()),
            },
        };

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

/// The current picture of the screen, read with GDI. DXGI Desktop Duplication
/// only reports changes (its first acquire carries no image), so without this a
/// session that starts on a still screen would show nothing until something
/// moved. Used at the start and after capture is lost.
#[cfg(windows)]
fn initial_frame(
    capturer: &addesk_capture::DxgiCapturer,
) -> Result<addesk_capture::Frame, addesk_capture::CaptureError> {
    let (w, h) = capturer.size();
    addesk_capture::grab_screen_gdi(w, h)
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

    // Start from a GDI grab (DXGI only reports changes, so a still screen would
    // otherwise give nothing), then keep feeding frames until the decoder emits one.
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut pending = Some(initial_frame(&capturer)?);
    let mut need_key = true;
    let mut decoded = None;
    while Instant::now() < deadline && decoded.is_none() {
        let next = match pending.take() {
            Some(f) => Ok(f),
            None => capturer.next_frame(Duration::from_millis(200)),
        };
        match next {
            Ok(frame) => {
                let e = encoder.encode(&frame, need_key)?;
                need_key = false;
                decoded = decoder.decode(&e.data)?;
            }
            Err(CaptureError::Timeout) => continue,
            Err(CaptureError::AccessLost) => {
                capturer = capturer.recreate()?;
                need_key = true;
                pending = Some(initial_frame(&capturer)?);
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

// ---------------------------------------------------------------------------
// Host: share this screen over the LAN (headless console).
// ---------------------------------------------------------------------------

/// Runs the host: captures and encodes the screen, and serves one viewer over
/// WebRTC. Capture/encode runs on a dedicated thread; the transport runs on a
/// tokio runtime on this thread.
#[cfg(windows)]
fn run_host_app() -> Result<(), Box<dyn std::error::Error>> {
    use addesk_capture::DxgiCapturer;
    use addesk_core::proto::ControlMessage;
    use addesk_core::transport::{run_host, HostHandles};
    use tokio::sync::mpsc;

    let ip = local_ipv4();

    let capturer = DxgiCapturer::new()?;
    let (width, height) = capturer.size();

    println!("ADdesk host: sharing a {width}x{height} screen");
    println!("ADdesk host: on the other PC run:  addesk-desktop view {ip}");
    println!("ADdesk host: waiting for a viewer on {ip}:{SIGNALING_PORT} ...");

    // Encoded frames flow capture-thread -> transport; key-frame requests flow
    // transport -> capture-thread.
    let (video_tx, video_rx) = mpsc::channel::<Vec<u8>>(4);
    let (force_key_tx, force_key_rx) = mpsc::unbounded_channel::<()>();
    // Input events flow transport -> injector thread.
    let (input_tx, mut input_rx) = mpsc::unbounded_channel::<addesk_core::proto::InputEvent>();
    // Host statistics flow capture-thread -> transport -> viewer.
    let (ctrl_out_tx, ctrl_out_rx) = mpsc::unbounded_channel::<ControlMessage>();
    // Bandwidth estimate flows transport -> capture-thread (latest value only).
    let (estimate_tx, estimate_rx) = tokio::sync::watch::channel(0u32);

    std::thread::Builder::new()
        .name("capture-encode".to_string())
        .spawn(move || {
            if let Err(e) = capture_encode_loop(capturer, video_tx, force_key_rx, ctrl_out_tx, estimate_rx) {
                eprintln!("capture/encode stopped: {e}");
            }
        })?;

    // Injector thread: applies the viewer's mouse and keyboard on this machine.
    // When the session ends the channel closes, and every key and button still
    // held is released, so nothing is left stuck down.
    std::thread::Builder::new()
        .name("inject".to_string())
        .spawn(move || {
            use addesk_input::{InputInjector, WinInjector};
            let mut injector = WinInjector::new();
            while let Some(event) = input_rx.blocking_recv() {
                if let Err(e) = injector.inject(event) {
                    eprintln!("inject: {e}");
                }
            }
            injector.release_all();
        })?;

    let rt = tokio::runtime::Runtime::new()?;
    rt.block_on(async move {
        let listener =
            tokio::net::TcpListener::bind(std::net::SocketAddr::new(ip, SIGNALING_PORT)).await?;
        run_host(
            listener,
            ip,
            (width, height),
            HostHandles {
                video_rx,
                force_keyframe_tx: force_key_tx,
                input_tx,
                control_out_rx: ctrl_out_rx,
                estimate_tx,
                max_bitrate_bps: bitrate::PROBE_CEILING,
            },
        )
        .await
    })?;

    println!("ADdesk host: session ended");
    Ok(())
}

/// How long the screen must be unchanged before the sharp frame is sent.
const SHARPEN_AFTER: std::time::Duration = std::time::Duration::from_millis(400);

/// What happened to a frame offered to the transport.
#[cfg(windows)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Sent {
    /// Encoded and queued for the viewer.
    Yes,
    /// The queue was full (no viewer yet, or it is behind): not encoded.
    Busy,
    /// The transport has gone away: the session is over.
    Closed,
}

/// Captures and encodes frames, sending encoded H.264 to the transport.
///
/// - The first picture comes from a GDI grab ([`initial_frame`]), because DXGI
///   only reports changes: on a still screen a viewer would otherwise see
///   nothing. The same happens after capture is lost.
/// - It never blocks on the transport. If the queue is full (no viewer
///   connected yet, or it has fallen behind), the frame is not encoded and a
///   key frame is owed instead, so the viewer resumes from the *current*
///   picture rather than an old backlog. The transport empties the queue and
///   asks for a key frame when a viewer connects.
/// - Pointer-only updates never reach here (the capturer filters them), and a
///   frame identical to the last one is skipped, so a still screen costs no
///   encoding.
/// - The encoder's bitrate follows the network's bandwidth estimate
///   ([`bitrate::encoder_target`]), so a slower link gets a lower bitrate
///   instead of a growing queue.
/// - After [`SHARPEN_AFTER`] of stillness, the last frame is sent once more as a
///   high-bitrate key frame, so text sharpens when you stop moving — but only
///   if the link can carry it quickly ([`bitrate::sharp_allowed`]).
/// - Owed key frames go out even on a still screen (re-encoding the last
///   frame), retried every 100 ms until there is room.
/// - About once a second, `HostStats` go to the viewer for its overlay.
#[cfg(windows)]
fn capture_encode_loop(
    mut capturer: addesk_capture::DxgiCapturer,
    video_tx: tokio::sync::mpsc::Sender<Vec<u8>>,
    mut force_key_rx: tokio::sync::mpsc::UnboundedReceiver<()>,
    stats_tx: tokio::sync::mpsc::UnboundedSender<addesk_core::proto::ControlMessage>,
    mut estimate_rx: tokio::sync::watch::Receiver<u32>,
) -> Result<(), Box<dyn std::error::Error>> {
    use addesk_capture::{CaptureError, Frame, ScreenCapturer};
    use addesk_codec::{H264Encoder, VideoEncoder};
    use addesk_core::proto::ControlMessage;
    use addesk_core::transport::INITIAL_ESTIMATE_BPS;
    use std::time::{Duration, Instant};
    use tokio::sync::mpsc::error::TrySendError;

    let verbose = std::env::var_os("ADDESK_VERBOSE").is_some();
    let simulate_still = std::env::var_os("ADDESK_SIMULATE_STILL").is_some();

    // Start where the transport's estimator starts; follow it from there.
    let mut estimate = INITIAL_ESTIMATE_BPS;
    let mut target = bitrate::encoder_target(estimate);
    let mut encoder = H264Encoder::new(target, 60.0)?;
    let mut last_sharp_bytes: Option<u64> = None;

    // `last` is the newest picture of the screen; `dirty` means it has not been
    // sent yet; `need_key` means the next frame sent must be a key frame.
    let mut last: Frame = initial_frame(&capturer)?;
    if verbose {
        eprintln!("host: first picture from a GDI grab ({}x{})", last.width, last.height);
    }
    let mut dirty = true;
    let mut need_key = true;
    let mut last_change = Instant::now();
    let mut sharpened = false;

    // Statistics window.
    #[derive(Default)]
    struct Window {
        frames: u32,
        encode: Duration,
        bytes: u64,
    }
    let mut win_start = Instant::now();
    let mut win = Window::default();

    // Encodes `frame` and queues it, unless the queue is full.
    let offer = |encoder: &mut H264Encoder,
                 frame: &Frame,
                 key: bool,
                 win: &mut Window|
     -> Result<Sent, Box<dyn std::error::Error>> {
        if video_tx.is_closed() {
            return Ok(Sent::Closed);
        }
        // Only this thread sends, so a free slot now is still free after encoding.
        if video_tx.capacity() == 0 {
            return Ok(Sent::Busy);
        }
        let t = Instant::now();
        let encoded = encoder.encode(frame, key)?;
        win.encode += t.elapsed();
        win.frames += 1;
        win.bytes += encoded.data.len() as u64;
        Ok(match video_tx.try_send(encoded.data) {
            Ok(()) => Sent::Yes,
            Err(TrySendError::Full(_)) => Sent::Busy,
            Err(TrySendError::Closed(_)) => Sent::Closed,
        })
    };

    loop {
        // Key-frame requests: from the viewer, or from the transport when a
        // viewer connects.
        while force_key_rx.try_recv().is_ok() {
            need_key = true;
        }

        // Follow the bandwidth estimate (task 4.5).
        if estimate_rx.has_changed().unwrap_or(false) {
            estimate = *estimate_rx.borrow_and_update();
            let new_target = bitrate::encoder_target(estimate);
            if bitrate::worth_changing(target, new_target) {
                encoder.set_bitrate(new_target)?;
                if verbose {
                    eprintln!(
                        "host: estimate {:.2} Mbps -> encoder {:.2} Mbps",
                        estimate as f64 / 1e6,
                        new_target as f64 / 1e6
                    );
                }
                target = new_target;
            }
        }

        // ADDESK_SIMULATE_STILL=1 ignores every change DXGI reports, which is
        // what a perfectly still screen looks like (for testing on a PC whose
        // screen never stops moving).
        let captured = if simulate_still {
            std::thread::sleep(Duration::from_millis(100));
            Err(CaptureError::Timeout)
        } else {
            capturer.next_frame(Duration::from_millis(100))
        };
        match captured {
            Ok(frame) => {
                let unchanged = last.width == frame.width && last.data == frame.data;
                if !unchanged {
                    last = frame;
                    dirty = true;
                    last_change = Instant::now();
                    sharpened = false;
                }
            }
            Err(CaptureError::Timeout) => {} // screen unchanged
            Err(CaptureError::AccessLost) => {
                capturer = capturer.recreate()?;
                last = initial_frame(&capturer)?;
                dirty = true;
                need_key = true;
                last_change = Instant::now();
                sharpened = false;
            }
            Err(e) => return Err(e.into()),
        }

        // Send whatever is owed: a new picture, or a key frame.
        if dirty || need_key {
            match offer(&mut encoder, &last, need_key, &mut win)? {
                Sent::Yes => {
                    dirty = false;
                    need_key = false;
                    // Whatever was just sent is at the normal bitrate, so the
                    // sharp frame is owed again, 400 ms after it. (This also
                    // covers a key frame re-sent when a viewer connects: one
                    // sharpened before anyone watched was thrown away.)
                    sharpened = false;
                    last_change = Instant::now();
                }
                // A frame of the chain was skipped: the next one must stand alone.
                Sent::Busy => need_key = true,
                Sent::Closed => break,
            }
        } else if !sharpened
            && last_change.elapsed() >= SHARPEN_AFTER
            && bitrate::sharp_allowed(estimate, last_sharp_bytes)
        {
            // Still for a moment, and the link can take it: send one sharp key
            // frame, then go back to the normal bitrate. If there is no room,
            // or the link is too slow just now, try again next time round.
            encoder.set_bitrate(bitrate::sharp_bitrate(target))?;
            encoder.force_key_frame();
            let (bytes_before, t) = (win.bytes, Instant::now());
            let sent = offer(&mut encoder, &last, true, &mut win)?;
            encoder.set_bitrate(target)?;
            match sent {
                Sent::Yes => {
                    sharpened = true;
                    let size = win.bytes - bytes_before;
                    last_sharp_bytes = Some(size);
                    if verbose {
                        eprintln!(
                            "host: sharp frame {} KB in {:.1} ms (~{:.0} ms to pace out at {:.1} Mbps)",
                            size / 1024,
                            t.elapsed().as_secs_f64() * 1000.0,
                            bitrate::pacing_time(size, estimate).as_secs_f64() * 1000.0,
                            estimate as f64 / 1e6
                        );
                    }
                }
                Sent::Busy => {}
                Sent::Closed => break,
            }
        }

        let elapsed = win_start.elapsed();
        if elapsed >= Duration::from_secs(1) {
            let secs = elapsed.as_secs_f64();
            let _ = stats_tx.send(ControlMessage::HostStats {
                fps: (win.frames as f64 / secs) as f32,
                encode_ms: if win.frames > 0 {
                    (win.encode.as_secs_f64() * 1000.0 / win.frames as f64) as f32
                } else {
                    0.0
                },
                kbps: (win.bytes as f64 * 8.0 / 1000.0 / secs) as u32,
                target_kbps: target / 1000,
                estimate_kbps: estimate / 1000,
            });
            win_start = Instant::now();
            win = Window::default();
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Viewer: show a remote host's screen.
// ---------------------------------------------------------------------------

/// Runs the viewer: connects to a host, and displays the decoded remote screen
/// in a Slint window. The transport runs on a tokio runtime on one thread; a
/// decode thread turns received frames into images for the UI.
#[cfg(windows)]
fn run_view_app(host_ip: std::net::IpAddr) -> Result<(), Box<dyn std::error::Error>> {
    use addesk_core::transport::{run_viewer, ViewerHandles};
    use tokio::sync::mpsc;

    use addesk_core::proto::{InputEvent, MouseButton};
    use addesk_input::scancode::text_to_hid;

    let ui = MainWindow::new()?;
    ui.set_window_title(format!("ADdesk — viewing {host_ip}").into());
    ui.set_stats(format!("connecting to {host_ip} ...").into());
    let weak = ui.as_weak();
    let local_ip = local_ipv4();

    let (video_tx, video_rx) = mpsc::unbounded_channel::<Vec<u8>>();
    let (control_tx, control_rx) = mpsc::unbounded_channel();
    let (input_tx, input_rx) = mpsc::unbounded_channel::<InputEvent>();

    // Window input -> InputEvents for the host. Positions arrive from the UI
    // already as a fraction of the picture (see ui/main.slint).
    let tx = input_tx.clone();
    ui.on_mouse_moved(move |x, y| {
        let _ = tx.send(InputEvent::MouseMove { x, y });
    });
    let tx = input_tx.clone();
    ui.on_mouse_button(move |x, y, button, pressed| {
        let button = match button {
            0 => MouseButton::Left,
            1 => MouseButton::Right,
            _ => MouseButton::Middle,
        };
        // Move first so the click lands where the pointer is.
        let _ = tx.send(InputEvent::MouseMove { x, y });
        let _ = tx.send(InputEvent::MouseButton { button, pressed });
    });
    let tx = input_tx.clone();
    ui.on_mouse_wheel(move |dx, dy| {
        let _ = tx.send(InputEvent::MouseWheel { dx, dy });
    });
    let tx = input_tx.clone();
    ui.on_special_key(move |hid, pressed| {
        let _ = tx.send(InputEvent::Key {
            hid_usage: hid as u16,
            pressed,
        });
    });
    let tx = input_tx;
    ui.on_text_key(move |text, pressed| {
        if let Some(hid_usage) = text_to_hid(&text) {
            let _ = tx.send(InputEvent::Key { hid_usage, pressed });
        }
    });

    let (net_tx, net_rx) = mpsc::unbounded_channel();
    let (sample_tx, sample_rx) = std::sync::mpsc::channel();

    // Decode + display thread, and the stats thread that feeds the overlay.
    let weak_stats = ui.as_weak();
    std::thread::Builder::new()
        .name("decode-display".to_string())
        .spawn(move || decode_display_loop(video_rx, sample_tx, weak))?;
    std::thread::Builder::new()
        .name("stats".to_string())
        .spawn(move || stats_loop(sample_rx, control_rx, net_rx, weak_stats))?;

    // Transport thread (tokio).
    let weak_err = ui.as_weak();
    std::thread::Builder::new()
        .name("viewer-transport".to_string())
        .spawn(move || {
            let rt = match tokio::runtime::Runtime::new() {
                Ok(rt) => rt,
                Err(e) => {
                    eprintln!("viewer: runtime: {e}");
                    return;
                }
            };
            let addr = std::net::SocketAddr::new(host_ip, SIGNALING_PORT);
            if let Err(e) = rt.block_on(run_viewer(
                addr,
                local_ip,
                ViewerHandles {
                    video_tx,
                    control_tx,
                    input_rx,
                    net_tx,
                },
            )) {
                let msg = format!("connection ended: {e}");
                eprintln!("viewer: {msg}");
                let _ = weak_err.upgrade_in_event_loop(move |ui| ui.set_stats(msg.into()));
            }
        })?;

    ui.run()?;
    Ok(())
}

/// One decoded frame, reported by the decode thread to the stats thread.
#[cfg(windows)]
struct FrameSample {
    encoded_bytes: usize,
    decode: std::time::Duration,
}

/// Receives encoded frames, decodes them, posts images to the UI thread, and
/// reports each frame to the stats thread.
#[cfg(windows)]
fn decode_display_loop(
    mut video_rx: tokio::sync::mpsc::UnboundedReceiver<Vec<u8>>,
    samples: std::sync::mpsc::Sender<FrameSample>,
    weak: slint::Weak<MainWindow>,
) {
    use addesk_codec::{H264Decoder, VideoDecoder};
    use std::time::Instant;

    let mut decoder = match H264Decoder::new() {
        Ok(d) => d,
        Err(e) => {
            eprintln!("viewer: decoder: {e}");
            return;
        }
    };

    while let Some(data) = video_rx.blocking_recv() {
        let t = Instant::now();
        match decoder.decode(&data) {
            Ok(Some(frame)) => {
                let buf = bgra_frame_to_rgba_buffer(&frame);
                let _ = samples.send(FrameSample {
                    encoded_bytes: data.len(),
                    decode: t.elapsed(),
                });
                if weak
                    .upgrade_in_event_loop(move |ui| ui.set_frame(slint::Image::from_rgba8(buf)))
                    .is_err()
                {
                    break; // window closed
                }
            }
            Ok(None) => {} // decoder needs more data
            Err(e) => eprintln!("viewer: decode: {e}"),
        }
    }
}

/// Merges frame samples, host control messages and network stats into the
/// overlay text about once a second. Also passes `ScreenInfo` to the UI, which
/// needs the remote size to map the pointer onto the picture.
#[cfg(windows)]
fn stats_loop(
    samples: std::sync::mpsc::Receiver<FrameSample>,
    mut control_rx: tokio::sync::mpsc::UnboundedReceiver<addesk_core::proto::ControlMessage>,
    mut net_rx: tokio::sync::mpsc::UnboundedReceiver<addesk_core::transport::NetStats>,
    weak: slint::Weak<MainWindow>,
) {
    use std::sync::mpsc::RecvTimeoutError;
    use std::time::{Duration, Instant};

    let mut stats = stats::ViewerStats::new(Instant::now());
    loop {
        match samples.recv_timeout(Duration::from_millis(200)) {
            Ok(s) => stats.on_frame(s.encoded_bytes, s.decode),
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => break, // decode thread ended
        }
        while let Ok(msg) = control_rx.try_recv() {
            if let Some((w, h)) = stats.on_control(&msg) {
                let _ = weak.upgrade_in_event_loop(move |ui| {
                    ui.set_remote_width(w as i32);
                    ui.set_remote_height(h as i32);
                });
            }
        }
        while let Ok(n) = net_rx.try_recv() {
            stats.on_net(n);
        }
        if let Some(text) = stats.tick(Instant::now()) {
            if weak
                .upgrade_in_event_loop(move |ui| {
                    ui.set_stats(text.compact.into());
                    ui.set_stats_detail(text.detail.into());
                })
                .is_err()
            {
                break; // window closed
            }
        }
    }
}

/// Connects as a viewer, decodes the first received frame, writes it to `path`
/// and returns. Used to verify the host->viewer path end to end without a window.
#[cfg(windows)]
fn run_view_snapshot(
    host_ip: std::net::IpAddr,
    path: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    use addesk_codec::{H264Decoder, VideoDecoder};
    use addesk_core::transport::{run_viewer, ViewerHandles};
    use std::time::Duration;
    use tokio::sync::mpsc;

    let local_ip = local_ipv4();
    let (video_tx, mut video_rx) = mpsc::unbounded_channel::<Vec<u8>>();
    let (control_tx, _control_rx) = mpsc::unbounded_channel();
    // No input or stats in snapshot mode.
    let (_input_tx, input_rx) = mpsc::unbounded_channel();
    let (net_tx, _net_rx) = mpsc::unbounded_channel();
    let (done_tx, done_rx) = std::sync::mpsc::channel::<(u32, u32)>();

    // Decode thread: save the first decodable frame, then signal done.
    let path_owned = path.to_string();
    std::thread::spawn(move || {
        let mut decoder = match H264Decoder::new() {
            Ok(d) => d,
            Err(e) => {
                eprintln!("view-snapshot: decoder: {e}");
                return;
            }
        };
        while let Some(data) = video_rx.blocking_recv() {
            match decoder.decode(&data) {
                Ok(Some(frame)) => {
                    let buf = bgra_frame_to_rgba_buffer(&frame);
                    if let Err(e) = image::save_buffer(
                        &path_owned,
                        buf.as_bytes(),
                        frame.width,
                        frame.height,
                        image::ExtendedColorType::Rgba8,
                    ) {
                        eprintln!("view-snapshot: save: {e}");
                        return;
                    }
                    let _ = done_tx.send((frame.width, frame.height));
                    return;
                }
                Ok(None) => {}
                Err(e) => eprintln!("view-snapshot: decode: {e}"),
            }
        }
    });

    // Transport thread: run the viewer until we have our frame (or we exit).
    std::thread::spawn(move || {
        let rt = match tokio::runtime::Runtime::new() {
            Ok(rt) => rt,
            Err(e) => {
                eprintln!("view-snapshot: runtime: {e}");
                return;
            }
        };
        let addr = std::net::SocketAddr::new(host_ip, SIGNALING_PORT);
        let _ = rt.block_on(run_viewer(
            addr,
            local_ip,
            ViewerHandles {
                video_tx,
                control_tx,
                input_rx,
                net_tx,
            },
        ));
    });

    match done_rx.recv_timeout(Duration::from_secs(15)) {
        Ok((w, h)) => {
            println!("view-snapshot: saved {w}x{h} decoded frame to {path}");
            Ok(())
        }
        Err(_) => {
            eprintln!("view-snapshot: no frame received within 15s");
            std::process::exit(1);
        }
    }
}

#[cfg(not(windows))]
fn run_loopback_app() -> Result<(), Box<dyn std::error::Error>> {
    eprintln!("loopback needs the Windows DXGI capturer; not available on this platform yet");
    std::process::exit(1);
}

/// Non-destructive check that input injection reaches the OS (see
/// `addesk_input::win::self_test`): moves and restores the pointer, and taps
/// Left Ctrl. Types nothing.
#[cfg(windows)]
fn run_inject_selftest() -> Result<(), Box<dyn std::error::Error>> {
    match addesk_input::win::self_test() {
        Ok(lines) => {
            for l in lines {
                println!("inject-selftest: {l}");
            }
            println!("inject-selftest: PASS");
            Ok(())
        }
        Err(report) => {
            eprintln!("{report}");
            eprintln!("inject-selftest: FAIL");
            std::process::exit(1);
        }
    }
}

/// Measures click-to-picture latency and frame rate (task 6.2 / 6.4).
///
/// Run `addesk-desktop host` on the same PC first. The probe connects as a
/// viewer, shows a small black square (always on top, at a fixed spot), and
/// then repeatedly clicks it **through the real input path**: an `InputEvent`
/// goes over WebRTC to the host, the host injects the click with `SendInput`,
/// the square flips colour, the host captures and encodes the change, and the
/// probe decodes the video and watches the square's pixels. Each trial times:
///
/// - input:  click sent  -> click arrives at the square
/// - video:  click arrives -> the flip is visible in a decoded frame
/// - total:  click sent  -> flip visible (everything but display scan-out)
///
/// Then a motion phase enlarges the square and animates it every frame for a
/// few seconds, and reports the frame rate the viewer actually receives, the
/// host's encode time and the network round-trip time.
///
/// Note: it moves this PC's pointer onto the probe square while it runs.
#[cfg(windows)]
fn run_latency_probe(host_ip: std::net::IpAddr) -> Result<(), Box<dyn std::error::Error>> {
    use addesk_codec::{H264Decoder, VideoDecoder};
    use addesk_core::proto::{ControlMessage, InputEvent, MouseButton};
    use addesk_core::transport::{run_viewer, NetStats, ViewerHandles};
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};
    use tokio::sync::mpsc;

    const TRIALS: usize = 20;
    // Where the square goes (physical pixels on the primary monitor).
    const PROBE_X: i32 = 160;
    const PROBE_Y: i32 = 160;

    let ui = ProbeWindow::new()?;
    ui.window().set_position(slint::PhysicalPosition::new(PROBE_X, PROBE_Y));

    // The moment the square last received a click.
    let clicked: Arc<Mutex<Option<Instant>>> = Arc::new(Mutex::new(None));
    {
        let clicked = clicked.clone();
        ui.on_clicked_at(move || *clicked.lock().unwrap() = Some(Instant::now()));
    }

    let local_ip = local_ipv4();
    let (video_tx, mut video_rx) = mpsc::unbounded_channel::<Vec<u8>>();
    let (control_tx, mut control_rx) = mpsc::unbounded_channel::<ControlMessage>();
    let (input_tx, input_rx) = mpsc::unbounded_channel::<InputEvent>();
    let (net_tx, mut net_rx) = mpsc::unbounded_channel::<NetStats>();

    // Pixel to watch in the decoded video (set once the window geometry is known).
    let watch_x = Arc::new(AtomicU32::new(u32::MAX));
    let watch_y = Arc::new(AtomicU32::new(u32::MAX));
    // Decode thread -> controller: (when the frame was decoded, luma at the
    // watched pixel, encoded size).
    let (seen_tx, seen_rx) = std::sync::mpsc::channel::<(Instant, f32, usize)>();
    // Set by the controller to save the next decoded frame as a PNG.
    let dump_path: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    {
        let (wx, wy) = (watch_x.clone(), watch_y.clone());
        let dump_path = dump_path.clone();
        std::thread::spawn(move || {
            let mut decoder = match H264Decoder::new() {
                Ok(d) => d,
                Err(e) => return eprintln!("probe: decoder: {e}"),
            };
            while let Some(data) = video_rx.blocking_recv() {
                if let Ok(Some(f)) = decoder.decode(&data) {
                    let now = Instant::now();
                    if let Some(path) = dump_path.lock().unwrap().take() {
                        let buf = bgra_frame_to_rgba_buffer(&f);
                        let _ = image::save_buffer(&path, buf.as_bytes(), f.width, f.height, image::ExtendedColorType::Rgba8);
                    }
                    let (x, y) = (wx.load(Ordering::Relaxed), wy.load(Ordering::Relaxed));
                    let luma = sample_luma(&f, x, y).unwrap_or(-1.0);
                    if seen_tx.send((now, luma, data.len())).is_err() {
                        break;
                    }
                }
            }
        });
    }

    // Transport.
    std::thread::spawn(move || {
        let rt = match tokio::runtime::Runtime::new() {
            Ok(rt) => rt,
            Err(e) => return eprintln!("probe: runtime: {e}"),
        };
        let addr = std::net::SocketAddr::new(host_ip, SIGNALING_PORT);
        if let Err(e) = rt.block_on(run_viewer(
            addr,
            local_ip,
            ViewerHandles {
                video_tx,
                control_tx,
                input_rx,
                net_tx,
            },
        )) {
            eprintln!("probe: connection ended: {e}");
        }
    });

    // Controller: runs the trials off the UI thread, then quits the window.
    let weak = ui.as_weak();
    std::thread::spawn(move || {
        let result = (|| -> Result<String, String> {
            // 1. Wait for the remote size.
            let deadline = Instant::now() + Duration::from_secs(20);
            let (rw, rh) = loop {
                if Instant::now() > deadline {
                    return Err(format!("no ScreenInfo from {host_ip}:{SIGNALING_PORT} — is `addesk-desktop host` running?"));
                }
                match control_rx.try_recv() {
                    Ok(ControlMessage::ScreenInfo { width, height }) => break (width, height),
                    Ok(_) => {}
                    Err(_) => std::thread::sleep(Duration::from_millis(20)),
                }
            };

            // 2. Where is the square, in physical pixels?
            let (geo_tx, geo_rx) = std::sync::mpsc::channel();
            weak.upgrade_in_event_loop(move |ui| {
                let p = ui.window().position();
                let s = ui.window().size();
                let _ = geo_tx.send((p.x, p.y, s.width as i32, s.height as i32));
            })
            .map_err(|e| e.to_string())?;
            let (px, py, sw, sh) = geo_rx.recv_timeout(Duration::from_secs(5)).map_err(|e| e.to_string())?;
            let (cx, cy) = (px + sw / 2, py + sh / 2);
            if cx < 0 || cy < 0 || cx as u32 >= rw || cy as u32 >= rh {
                return Err(format!("probe square at ({cx}, {cy}) is not on the {rw}x{rh} captured screen"));
            }
            watch_x.store(cx as u32, Ordering::Relaxed);
            watch_y.store(cy as u32, Ordering::Relaxed);
            let (fx, fy) = (cx as f32 / rw as f32, cy as f32 / rh as f32);

            // Latest luma of the watched pixel, draining older samples.
            let latest = |rx: &std::sync::mpsc::Receiver<(Instant, f32, usize)>, wait: Duration| {
                let mut last = None;
                let end = Instant::now() + wait;
                while let Ok(s) = rx.recv_timeout(end.saturating_duration_since(Instant::now())) {
                    last = Some(s);
                    if Instant::now() >= end {
                        break;
                    }
                }
                last
            };

            // 3. Let the video settle (the square appears; the host sends a
            //    sharp frame after its still delay).
            let mut state = latest(&seen_rx, Duration::from_millis(1500)).map(|s| s.1).unwrap_or(-1.0);
            if state < 0.0 {
                return Err("no video frames showing the probe square".into());
            }

            // 4. Click trials.
            let click = |tx: &mpsc::UnboundedSender<InputEvent>| {
                let _ = tx.send(InputEvent::MouseMove { x: fx, y: fy });
                let _ = tx.send(InputEvent::MouseButton { button: MouseButton::Left, pressed: true });
                let _ = tx.send(InputEvent::MouseButton { button: MouseButton::Left, pressed: false });
            };
            let pause_ms: u64 = std::env::var("ADDESK_PROBE_PAUSE_MS")
                .ok()
                .and_then(|s| s.parse().ok())
                .unwrap_or(250);
            let mut totals = Vec::new();
            let mut inputs = Vec::new();
            let mut videos = Vec::new();
            let mut misses = 0;
            for _ in 0..TRIALS {
                // Drop any old samples so only frames after the click count.
                while seen_rx.try_recv().is_ok() {}
                *clicked.lock().unwrap() = None;
                let want_bright = state < 128.0;
                let t0 = Instant::now();
                click(&input_tx);
                let deadline = t0 + Duration::from_secs(2);
                let mut hit = None;
                while let Ok((t, luma, _)) = seen_rx.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
                    if (want_bright && luma > 180.0) || (!want_bright && luma >= 0.0 && luma < 75.0) {
                        hit = Some((t, luma));
                        break;
                    }
                }
                match hit {
                    Some((t1, luma)) => {
                        state = luma;
                        totals.push(t1 - t0);
                        if let Some(tc) = *clicked.lock().unwrap() {
                            inputs.push(tc.saturating_duration_since(t0));
                            videos.push(t1.saturating_duration_since(tc));
                        }
                    }
                    None => misses += 1,
                }
                // Pause, so each trial starts from a still screen, as a real
                // click on an idle desktop would. ADDESK_PROBE_PAUSE_MS longer
                // than the host's 400 ms still delay makes every click follow a
                // sharp frame (the worst case for the pacer queue).
                std::thread::sleep(Duration::from_millis(pause_ms));
                while seen_rx.try_recv().is_ok() {}
            }
            if totals.is_empty() {
                return Err(format!("none of {TRIALS} clicks showed up in the video"));
            }

            // 5. Motion phase: a large window animated every frame.
            let _ = weak.upgrade_in_event_loop(move |ui| {
                ui.set_big(true);
                ui.set_animate(true);
            });
            std::thread::sleep(Duration::from_millis(1500)); // warm up
            while seen_rx.try_recv().is_ok() {}
            while control_rx.try_recv().is_ok() {}
            // Optional proof the motion is really in the video: ask the decode
            // thread to save the next frame (ADDESK_PROBE_DUMP=<path.png>).
            if let Some(path) = std::env::var_os("ADDESK_PROBE_DUMP") {
                *dump_path.lock().unwrap() = Some(path.to_string_lossy().into_owned());
            }
            let motion_start = Instant::now();
            let mut frames = 0u32;
            let mut bytes = 0u64;
            let mut host = Vec::new();
            let mut rtt = Vec::new();
            let mut rates: Option<(u32, u32)> = None;
            while motion_start.elapsed() < Duration::from_secs(5) {
                if let Ok((_, _, n)) = seen_rx.recv_timeout(Duration::from_millis(50)) {
                    frames += 1;
                    bytes += n as u64;
                }
                while let Ok(m) = control_rx.try_recv() {
                    if let ControlMessage::HostStats {
                        fps,
                        encode_ms,
                        kbps,
                        target_kbps,
                        estimate_kbps,
                    } = m
                    {
                        host.push((fps, encode_ms, kbps));
                        rates = Some((target_kbps, estimate_kbps));
                    }
                }
                while let Ok(n) = net_rx.try_recv() {
                    if let Some(r) = n.rtt_ms {
                        rtt.push(r);
                    }
                }
            }
            let secs = motion_start.elapsed().as_secs_f64();
            let _ = weak.upgrade_in_event_loop(|ui| ui.set_animate(false));

            // 6. Report.
            let ms = |d: &Duration| d.as_secs_f64() * 1000.0;
            let summary = |name: &str, v: &mut Vec<Duration>| -> String {
                if v.is_empty() {
                    return format!("{name:<7} n/a");
                }
                v.sort();
                let p = |q: f64| ms(&v[((v.len() - 1) as f64 * q).round() as usize]);
                format!(
                    "{name:<7} median {:6.1} ms   p90 {:6.1} ms   min {:6.1} ms   max {:6.1} ms",
                    p(0.5),
                    p(0.9),
                    ms(&v[0]),
                    ms(&v[v.len() - 1])
                )
            };
            let host_line = if host.is_empty() {
                "host    n/a".to_string()
            } else {
                let n = host.len() as f32;
                let fps = host.iter().map(|h| h.0).sum::<f32>() / n;
                let enc = host.iter().map(|h| h.1).sum::<f32>() / n;
                let kbps = host.iter().map(|h| h.2 as f32).sum::<f32>() / n;
                format!("host    {fps:.1} fps encoded   encode {enc:.1} ms/frame   {:.1} Mbps", kbps / 1000.0)
            };
            let rtt_line = if rtt.is_empty() {
                "network RTT n/a".to_string()
            } else {
                rtt.sort_by(|a, b| a.partial_cmp(b).unwrap());
                format!("network RTT median {:.2} ms", rtt[rtt.len() / 2])
            };
            let rate_line = match rates {
                Some((t, e)) => format!(
                    "bitrate encoder target {:.1} Mbps, estimate {:.1} Mbps (at the end)",
                    t as f64 / 1000.0,
                    e as f64 / 1000.0
                ),
                None => "bitrate n/a".to_string(),
            };
            Ok(format!(
                "screen  {rw}x{rh}, probe square at ({cx}, {cy}), {pause_ms} ms between clicks\n\
                 clicks  {} of {TRIALS} seen ({misses} missed)\n\
                 {}\n{}\n{}\n\
                 motion  1280x720 animated region for {secs:.1} s:\n\
                 viewer  {:.1} fps received   {:.1} Mbps\n\
                 {host_line}\n{rate_line}\n{rtt_line}",
                totals.len(),
                summary("total", &mut totals),
                summary("input", &mut inputs),
                summary("video", &mut videos),
                frames as f64 / secs,
                bytes as f64 * 8.0 / 1_000_000.0 / secs,
            ))
        })();
        match result {
            Ok(report) => {
                for line in report.lines() {
                    println!("latency-probe: {line}");
                }
            }
            Err(e) => eprintln!("latency-probe: FAILED: {e}"),
        }
        let _ = slint::invoke_from_event_loop(|| {
            let _ = slint::quit_event_loop();
        });
    });

    ui.run()?;
    Ok(())
}

/// Average luma of a 5x5 patch centred on (x, y) in a BGRA frame.
#[cfg(windows)]
fn sample_luma(frame: &addesk_capture::Frame, x: u32, y: u32) -> Option<f32> {
    if x == u32::MAX || x + 2 >= frame.width || y + 2 >= frame.height || x < 2 || y < 2 {
        return None;
    }
    let mut sum = 0.0;
    for dy in 0..5 {
        for dx in 0..5 {
            let o = ((y + dy - 2) * frame.stride + (x + dx - 2) * 4) as usize;
            let (b, g, r) = (frame.data[o] as f32, frame.data[o + 1] as f32, frame.data[o + 2] as f32);
            sum += 0.299 * r + 0.587 * g + 0.114 * b;
        }
    }
    Some(sum / 25.0)
}

#[cfg(not(windows))]
fn run_latency_probe(_host_ip: std::net::IpAddr) -> Result<(), Box<dyn std::error::Error>> {
    eprintln!("latency-probe is Windows-only in phase 1");
    std::process::exit(1);
}

#[cfg(not(windows))]
fn run_inject_selftest() -> Result<(), Box<dyn std::error::Error>> {
    eprintln!("inject-selftest is Windows-only in phase 1");
    std::process::exit(1);
}

#[cfg(not(windows))]
fn run_view_snapshot(
    _host_ip: std::net::IpAddr,
    _path: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    eprintln!("view-snapshot is Windows-only in phase 1");
    std::process::exit(1);
}

#[cfg(not(windows))]
fn run_snapshot(_path: &str) -> Result<(), Box<dyn std::error::Error>> {
    eprintln!("snapshot needs the Windows DXGI capturer; not available on this platform yet");
    std::process::exit(1);
}

#[cfg(not(windows))]
fn run_host_app() -> Result<(), Box<dyn std::error::Error>> {
    eprintln!("host needs the Windows DXGI capturer; not available on this platform yet");
    std::process::exit(1);
}

#[cfg(not(windows))]
fn run_view_app(_host_ip: std::net::IpAddr) -> Result<(), Box<dyn std::error::Error>> {
    // The viewer could run on other platforms later; it needs no capturer, only
    // a decoder and a window. Gated for now to keep phase 1 Windows-only.
    eprintln!("view is Windows-only in phase 1");
    std::process::exit(1);
}
