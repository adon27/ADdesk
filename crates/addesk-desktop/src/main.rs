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

// ---------------------------------------------------------------------------
// Host: share this screen over the LAN (headless console).
// ---------------------------------------------------------------------------

/// Runs the host: captures and encodes the screen, and serves one viewer over
/// WebRTC. Capture/encode runs on a dedicated thread; the transport runs on a
/// tokio runtime on this thread.
#[cfg(windows)]
fn run_host_app() -> Result<(), Box<dyn std::error::Error>> {
    use addesk_capture::{CaptureError, DxgiCapturer, ScreenCapturer};
    use addesk_core::transport::{run_host, HostHandles};
    use std::time::Duration;
    use tokio::sync::mpsc;

    let ip = local_ipv4();

    // Open the capturer and learn the screen size (the first frame is blank but
    // its dimensions are correct; it is consumed here, so the capture thread
    // starts on real frames).
    let mut capturer = DxgiCapturer::new()?;
    let (width, height) = loop {
        match capturer.next_frame(Duration::from_millis(500)) {
            Ok(f) => break (f.width, f.height),
            Err(CaptureError::Timeout) => continue,
            Err(CaptureError::AccessLost) => capturer = DxgiCapturer::new()?,
            Err(e) => return Err(e.into()),
        }
    };

    println!("ADdesk host: sharing a {width}x{height} screen");
    println!("ADdesk host: on the other PC run:  addesk-desktop view {ip}");
    println!("ADdesk host: waiting for a viewer on {ip}:{SIGNALING_PORT} ...");

    // Encoded frames flow capture-thread -> transport; key-frame requests flow
    // transport -> capture-thread.
    let (video_tx, video_rx) = mpsc::channel::<Vec<u8>>(4);
    let (force_key_tx, force_key_rx) = mpsc::unbounded_channel::<()>();
    // Input events flow transport -> injector thread.
    let (input_tx, mut input_rx) = mpsc::unbounded_channel::<addesk_core::proto::InputEvent>();

    std::thread::Builder::new()
        .name("capture-encode".to_string())
        .spawn(move || {
            if let Err(e) = capture_encode_loop(capturer, video_tx, force_key_rx) {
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
            },
        )
        .await
    })?;

    println!("ADdesk host: session ended");
    Ok(())
}

/// Captures and encodes frames, sending encoded H.264 to the transport. Blocks
/// on the bounded channel when the viewer is not yet draining, which naturally
/// paces capture to the link.
#[cfg(windows)]
fn capture_encode_loop(
    mut capturer: addesk_capture::DxgiCapturer,
    video_tx: tokio::sync::mpsc::Sender<Vec<u8>>,
    mut force_key_rx: tokio::sync::mpsc::UnboundedReceiver<()>,
) -> Result<(), Box<dyn std::error::Error>> {
    use addesk_capture::{CaptureError, DxgiCapturer, ScreenCapturer};
    use addesk_codec::{H264Encoder, VideoEncoder};
    use std::time::Duration;

    let mut encoder = H264Encoder::new(12_000_000, 60.0)?;
    let mut need_key = true;

    loop {
        // Honour any pending key-frame requests from the viewer.
        while force_key_rx.try_recv().is_ok() {
            need_key = true;
        }

        match capturer.next_frame(Duration::from_millis(100)) {
            Ok(frame) => {
                let encoded = encoder.encode(&frame, need_key)?;
                need_key = false;
                // blocking_send waits if the viewer is behind; Err means the
                // transport dropped the receiver (session ended).
                if video_tx.blocking_send(encoded.data).is_err() {
                    break;
                }
            }
            Err(CaptureError::Timeout) => continue, // screen unchanged
            Err(CaptureError::AccessLost) => {
                capturer = DxgiCapturer::new()?;
                need_key = true;
            }
            Err(e) => return Err(e.into()),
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

    // Decode + display thread.
    std::thread::Builder::new()
        .name("decode-display".to_string())
        .spawn(move || decode_display_loop(video_rx, control_rx, weak))?;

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

/// Receives encoded frames, decodes them, and posts images to the UI thread.
#[cfg(windows)]
fn decode_display_loop(
    mut video_rx: tokio::sync::mpsc::UnboundedReceiver<Vec<u8>>,
    mut control_rx: tokio::sync::mpsc::UnboundedReceiver<addesk_core::proto::ControlMessage>,
    weak: slint::Weak<MainWindow>,
) {
    use addesk_codec::{H264Decoder, VideoDecoder};
    use addesk_core::proto::ControlMessage;

    let mut decoder = match H264Decoder::new() {
        Ok(d) => d,
        Err(e) => {
            eprintln!("viewer: decoder: {e}");
            return;
        }
    };
    let mut stats = String::from("connected");

    while let Some(data) = video_rx.blocking_recv() {
        // Fold in any control updates (e.g. the remote screen size).
        while let Ok(msg) = control_rx.try_recv() {
            if let ControlMessage::ScreenInfo { width, height } = msg {
                stats = format!("remote {width}x{height}");
                // The UI needs the remote size to map the pointer onto the picture.
                let _ = weak.upgrade_in_event_loop(move |ui| {
                    ui.set_remote_width(width as i32);
                    ui.set_remote_height(height as i32);
                });
            }
        }

        match decoder.decode(&data) {
            Ok(Some(frame)) => {
                let buf = bgra_frame_to_rgba_buffer(&frame);
                let line = stats.clone();
                if weak
                    .upgrade_in_event_loop(move |ui| {
                        ui.set_frame(slint::Image::from_rgba8(buf));
                        ui.set_stats(line.into());
                    })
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
    // No input is sent in snapshot mode, but the sender must stay alive: the
    // viewer treats a closed input source as "done".
    let (input_tx, input_rx) = mpsc::unbounded_channel();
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
        let _keep_input_open = input_tx;
        let _ = rt.block_on(run_viewer(
            addr,
            local_ip,
            ViewerHandles {
                video_tx,
                control_tx,
                input_rx,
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
