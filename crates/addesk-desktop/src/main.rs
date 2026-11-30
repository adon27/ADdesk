//! ADdesk desktop app for Windows and Linux.
//!
//! Phase 1, task 3: a window that shows a [`Frame`] scaled to fit, and a local
//! loopback mode that runs the whole video pipeline in one process â€”
//! capture -> H.264 encode -> H.264 decode -> display â€” so the picture on
//! screen is what a remote viewer would actually see, not the raw capture.
//!
//! Run it with:
//!   `cargo run -p addesk-desktop --release` (defaults to loopback)
//!   `cargo run -p addesk-desktop --release -- loopback`

// The window is defined in `ui/main.slint` and compiled by `build.rs`.
slint::include_modules!();

mod account_cli;
mod app;
mod bitrate;
// Phase 6: the session broker (own sessions), Linux only.
#[cfg(target_os = "linux")]
mod broker;
mod connect;
mod stats;

fn main() {
    // Errors as one plain line, not Rust's debug form.
    if let Err(e) = run() {
        eprintln!("ADdesk: {e}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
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

    // No arguments: the app. On Linux without any display, ask on the
    // console which device to view instead.
    let Some(mode) = std::env::args().nth(1) else {
        #[cfg(not(windows))]
        if std::env::var_os("DISPLAY").is_none() && std::env::var_os("WAYLAND_DISPLAY").is_none() {
            return run_view_app(ask_target()?);
        }
        return app::run_app();
    };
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
        // Reachable by ADdesk ID through the signaling Worker (ADDESK_SERVER).
        // `host --service`: started by addesk-service (phase 7), not by hand.
        "host" if std::env::args().any(|a| a == "--service") => run_host_app(HostMode::Service, None),
        "host" => run_host_app(HostMode::Id, None),
        // Reachable by IP on the LAN only (phase 1 behaviour).
        "host-lan" => run_host_app(HostMode::Lan, None),
        // A LAN host that also shows the latency probe's square on this screen.
        "probe-host" => run_host_app(HostMode::ProbeLan, None),
        "view" => {
            // An ADdesk ID ("123 456 789", quoted, or 123456789) or a LAN IP.
            // With `--login ACCOUNT`, an own session on a session broker.
            let target = target_arg(2, "usage: addesk-desktop view <ID or host-ip> [--login ACCOUNT]");
            run_view_app(target)
        }
        "view-snapshot" => {
            // Connect as a viewer, save the first decoded frame to a PNG, exit.
            // Headless proof that the host->WebRTC->viewer path delivers a real
            // picture, without needing a visible window.
            // With `--type TEXT`, it first types TEXT and Enter on the host
            // through the input channel and saves the picture 2 s later: a
            // headless check that input arrives and the picture follows.
            // With `--login ACCOUNT`, an own session on a session broker.
            // With `--cad`, Ctrl+Alt+Del first (a host run by the ADdesk service).
            let usage = "usage: addesk-desktop view-snapshot <ID or host-ip> [path] [--type TEXT] [--login ACCOUNT] [--cad]";
            let target = target_arg(2, usage);
            let args: Vec<String> = std::env::args().collect();
            let typed = args.iter().position(|a| a == "--type").map(|i| args.get(i + 1).cloned().unwrap_or_default());
            let path = args
                .get(3)
                .filter(|a| !a.starts_with("--"))
                .cloned()
                .unwrap_or_else(|| "view-snapshot.png".to_string());
            run_view_snapshot(target, &path, typed)
        }
        // Phase 6: the session broker (root, Linux): own desktops for accounts.
        #[cfg(target_os = "linux")]
        "broker" => broker::run(std::env::args().skip(2).collect()),
        #[cfg(target_os = "linux")]
        "session-helper" => broker::session_helper(std::env::args().skip(2).collect()),
        "inject-selftest" => run_inject_selftest(),
        // Renders one app screen with sample data to a PNG (checking the look).
        "ui-snapshot" => {
            let args: Vec<String> = std::env::args().collect();
            match (args.get(2), args.get(3)) {
                (Some(screen), Some(path)) => app::ui_snapshot(screen, path),
                _ => Err("usage: addesk-desktop ui-snapshot <home|password|login|session|ended|request|bar> <file.png>".into()),
            }
        }
        // The ADdesk account (phase 3): signup, login, status, devices, ...
        "account" => account_cli::run(std::env::args().skip(2).collect()),
        // Remembered device keys (phase 4): list, verify <ID>, forget <ID>.
        "peers" => connect::peers_command(&std::env::args().skip(2).collect::<Vec<_>>()),
        "latency-probe" => {
            // Measures click-to-picture latency and frame rate against a host
            // running `probe-host` (on this PC or another; see run_latency_probe).
            // Without an IP it uses this PC's own address.
            if std::env::args().nth(2).is_none() {
                run_latency_probe(connect::Target::Lan(local_ipv4()))
            } else {
                run_latency_probe(target_arg(2, "usage: addesk-desktop latency-probe [host-ip]"))
            }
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
                "unknown mode `{other}`. try: host | host-lan | account <command> | peers | view <ID or ip> | probe-host | latency-probe [ip] | loopback | snapshot [path] | view-snapshot <ID or ip> [path] | inject-selftest | info"
            );
            std::process::exit(2);
        }
    }
}

/// The connection target in argument `n` (an ID or an IP), or exits with
/// `usage`.
fn target_arg(n: usize, usage: &str) -> connect::Target {
    let Some(arg) = std::env::args().nth(n) else {
        eprintln!("{usage}");
        std::process::exit(2);
    };
    // An ID may be typed as three separate words: `view 123 456 789`.
    let rest: Vec<String> = std::env::args().skip(n).collect();
    let joined = rest.join(" ");
    match connect::Target::parse(&arg).or_else(|e| {
        let first3: String = rest.iter().take(3).cloned().collect::<Vec<_>>().join(" ");
        connect::Target::parse(&first3).map_err(|_| e)
    }) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("{e} (got: {joined})");
            std::process::exit(2);
        }
    }
}

/// Asks on the console which device to view, until the answer parses.
#[cfg(not(windows))]
fn ask_target() -> std::io::Result<connect::Target> {
    use std::io::Write;
    println!("ADdesk {} viewer (this build can view other devices; sharing this screen comes later)", env!("CARGO_PKG_VERSION"));
    loop {
        print!("ADdesk ID or IP address of the device to view: ");
        std::io::stdout().flush()?;
        let mut line = String::new();
        if std::io::stdin().read_line(&mut line)? == 0 {
            std::process::exit(2); // no console
        }
        match connect::Target::parse(line.trim()) {
            Ok(t) => return Ok(t),
            Err(e) => println!("{e}"),
        }
    }
}

/// The fixed TCP port the host listens on for LAN signaling.
const SIGNALING_PORT: u16 = addesk_core::signal::lan::DEFAULT_PORT;

/// "k7m2p9xq" as "k7m2 p9xq", easier to read out.
fn group_password(p: &str) -> String {
    let (a, b) = p.split_at(p.len() / 2);
    format!("{a} {b}")
}

/// Watches which local address the OS routes from (once a second) and reports
/// each change, so the viewer can move its session to the new network with
/// an ICE restart (phase 2 task 7). While there is no network at all (the
/// lookup falls back to loopback) nothing is reported: the transport notices
/// the silence itself and retries, and the next real address is reported.
fn watch_network(start: std::net::IpAddr) -> tokio::sync::mpsc::UnboundedReceiver<std::net::IpAddr> {
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    let _ = std::thread::Builder::new().name("net-watch".to_string()).spawn(move || {
        let mut current = start;
        loop {
            std::thread::sleep(std::time::Duration::from_secs(1));
            let now = local_ipv4();
            if now != current && !now.is_loopback() && !now.is_unspecified() {
                println!("ADdesk viewer: network changed ({current} -> {now}); moving the session");
                current = now;
                if tx.send(now).is_err() {
                    return; // the session has ended
                }
            }
        }
    });
    rx
}

/// The host's connection password, for a viewer: `ADDESK_PASSWORD` if set,
/// otherwise asked for on the console.
fn viewer_password() -> std::io::Result<String> {
    if let Ok(p) = std::env::var("ADDESK_PASSWORD") {
        if !p.trim().is_empty() {
            return Ok(p);
        }
    }
    use std::io::Write;
    print!("Connection password (shown on the host): ");
    std::io::stdout().flush()?;
    let mut line = String::new();
    std::io::stdin().read_line(&mut line)?;
    Ok(line.trim().to_string())
}

/// Phase 6: `--login ACCOUNT` on the command line asks the host (a session
/// broker) for that account's own desktop. The account's password comes from
/// `ADDESK_LOGIN_PASSWORD`, or is asked for on the console without echo.
fn login_arg() -> Result<Option<addesk_core::transport::Login>, Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().collect();
    let Some(i) = args.iter().position(|a| a == "--login") else { return Ok(None) };
    let user = args.get(i + 1).filter(|u| !u.starts_with("--")).ok_or("--login needs an account name")?.clone();
    let password = match std::env::var("ADDESK_LOGIN_PASSWORD") {
        Ok(p) if !p.is_empty() => p,
        _ => rpassword::prompt_password(format!("Password for {user} on the other device: "))?,
    };
    Ok(Some(addesk_core::transport::Login { user, password: zeroize::Zeroizing::new(password) }))
}

/// The viewer's credentials: an own-session login, or the connection password.
fn viewer_credentials() -> Result<(String, Option<addesk_core::transport::Login>), Box<dyn std::error::Error>> {
    match login_arg()? {
        Some(login) => Ok((String::new(), Some(login))),
        None => Ok((viewer_password()?, None)),
    }
}

/// A viewer session: reaches the host (by ID through the Worker, or by IP on
/// the LAN), then runs.
async fn run_viewer_to(
    target: connect::Target,
    local_ip: std::net::IpAddr,
    handles: addesk_core::transport::ViewerHandles,
) -> Result<(), String> {
    let link = connect::viewer_link(&target).await?;
    addesk_core::transport::run_viewer(link, local_ip, handles).await.map_err(|e| e.to_string())
}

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
    ui.set_window_title("ADdesk â€” local loopback".into());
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
    let mut stats_line = String::from("startingâ€¦");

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
// Host: share this screen, by ADdesk ID or on the LAN (headless console).
// ---------------------------------------------------------------------------

/// Runs the host: captures and encodes the screen, and serves viewers over
/// WebRTC, one after another. Capture/encode runs on a dedicated thread. The
/// transport runs on a tokio runtime on this thread, or, for the probe, on
/// another thread while this one shows the probe's square ([`run_probe_target`]).
fn run_host_app(mode: HostMode, ui: Option<app::HostUi>) -> Result<(), Box<dyn std::error::Error>> {
    use addesk_capture::resilient::ResilientCapture;
    use addesk_core::proto::ControlMessage;
    use addesk_core::transport::{run_host_session, HostHandles};
    use tokio::sync::mpsc;

    let probe = mode == HostMode::ProbeLan;
    #[cfg(not(windows))]
    if probe {
        return Err("probe-host is Windows-only for now".into());
    }

    let ip = local_ipv4();

    // The screen size comes from the display output, which works even while
    // Windows refuses capture (lock screen, display off): the host starts
    // listening anyway and begins capturing as soon as it is allowed.
    #[cfg(windows)]
    let ((width, height), capture) = (addesk_capture::primary_screen_size()?, ResilientCapture::new(HostSource::from_env()));
    // Linux (phase 5): the X11 root window. Wayland is phase 14.
    #[cfg(not(windows))]
    let ((width, height), capture) = (x11_screen()?, ResilientCapture::new(addesk_capture::X11Source { display: None }));

    // Phase 7: the service's helper gets its permanent password and its
    // request token on stdin, and follows the login screen and UAC prompts.
    let service_link: Option<ServiceLink> = if mode == HostMode::Service {
        #[cfg(not(windows))]
        return Err("host --service is the helper of the Windows service".into());
        #[cfg(windows)]
        {
            addesk_capture::desktop::set_follow_input_desktop(true);
            Some(read_service_link()?)
        }
    } else {
        None
    };
    // A new connection password each start (phase 2 task 1.2), unless
    // ADDESK_PASSWORD fixes one (for scripted two-PC runs).
    let fixed = match &service_link {
        Some(l) => Ok(l.password.clone()),
        None => std::env::var("ADDESK_PASSWORD"),
    };
    let password = match fixed {
        Ok(p) if !p.trim().is_empty() => {
            // A fixed password must not be guessable (review finding 8).
            let p = addesk_core::auth::normalize_password(&p);
            if p.chars().count() < addesk_core::identity::PASSWORD_LEN {
                return Err(format!(
                    "ADDESK_PASSWORD is too short: use at least {} characters (or leave it unset for a random one)",
                    addesk_core::identity::PASSWORD_LEN
                )
                .into());
            }
            p
        }
        _ => addesk_core::identity::connection_password()?,
    };
    let (ui_events, mut ui_commands, unattended) = match ui {
        Some(u) => (Some(u.events), Some(u.commands), Some(u.unattended)),
        None => (None, None, None),
    };
    let report = {
        let events = ui_events.clone();
        move |e: app::HostEvent| {
            if let Some(tx) = &events {
                let _ = tx.send(e);
            }
        }
    };
    report(app::HostEvent::Password(group_password(&password)));
    // Who passed the identity check last: named in the being-controlled bar
    // once they also give the right password.
    let last_viewer = std::sync::Arc::new(std::sync::Mutex::new(app::ViewerInfo::default()));
    // With the app: a question for the person here, unless unattended access
    // is on. The answer comes from the request dialog.
    let ask_first: Option<Box<dyn Fn() -> Option<addesk_core::transport::Approval> + Send>> =
        match (ui_events.clone(), unattended) {
            (Some(events), Some(unattended)) => {
                let who = last_viewer.clone();
                Some(Box::new(move || {
                    if unattended.load(std::sync::atomic::Ordering::SeqCst) {
                        return None;
                    }
                    let events = events.clone();
                    let who = who.clone();
                    let ask: addesk_core::transport::ApprovalAsk = std::sync::Arc::new(move || {
                        let (reply, answer) = tokio::sync::oneshot::channel();
                        let info = who.lock().map(|w| w.clone()).unwrap_or_default();
                        // No app to ask: the dropped reply counts as no.
                        let _ = events.send(app::HostEvent::Request(info, reply));
                        answer
                    });
                    Some(addesk_core::transport::Approval { ask, timeout: addesk_core::transport::APPROVAL_TIMEOUT })
                }))
            }
            _ => None,
        };
    let (auth_tx, mut auth_rx) = mpsc::unbounded_channel();
    let auth = addesk_core::auth::HostAuth {
        events: Some(auth_tx),
        ..addesk_core::auth::HostAuth::new(password.clone())
    };
    let auth_report = report.clone();
    let who = last_viewer.clone();
    std::thread::Builder::new().name("auth-log".to_string()).spawn(move || {
        use addesk_core::auth::AuthEvent;
        while let Some(event) = auth_rx.blocking_recv() {
            match event {
                AuthEvent::Accepted => {
                    println!("ADdesk host: viewer gave the right password");
                    let name = who.lock().map(|w| w.who.clone()).unwrap_or_default();
                    auth_report(app::HostEvent::Controlled(name));
                }
                AuthEvent::Failed { failures, retry_after } => println!(
                    "ADdesk host: WRONG PASSWORD from a viewer ({failures} in a row); next attempt allowed in {} s",
                    retry_after.as_secs()
                ),
                AuthEvent::Refused { retry_after } => println!(
                    "ADdesk host: refused a password attempt (too many wrong); allowed again in {} s",
                    retry_after.as_secs()
                ),
            }
        }
    })?;

    println!("ADdesk host: sharing a {width}x{height} screen");
    // The service's permanent password never goes to its log.
    if service_link.is_some() {
        println!("ADdesk host: connection password:  the service's permanent password");
    } else {
        println!("ADdesk host: connection password:  {}", group_password(&password));
    }
    match mode {
        HostMode::ProbeLan => {
            println!("ADdesk host: latency probe square shown; on the other PC run:  addesk-desktop latency-probe {ip}");
            println!("ADdesk host: waiting for a viewer on {ip}:{SIGNALING_PORT} ...");
        }
        HostMode::Lan => {
            println!("ADdesk host: on the other PC run:  addesk-desktop view {ip}");
            println!("ADdesk host: waiting for viewers on {ip}:{SIGNALING_PORT} ...");
        }
        // The ID is printed once registered (below).
        HostMode::Id | HostMode::Service => {}
    }

    // Encoded frames flow capture-thread -> transport; key-frame requests flow
    // transport -> capture-thread.
    let (video_tx, video_rx) = mpsc::channel::<Vec<u8>>(4);
    let (force_key_tx, force_key_rx) = mpsc::unbounded_channel::<()>();
    // Host statistics flow capture-thread -> transport -> viewer.
    let (ctrl_out_tx, ctrl_out_rx) = mpsc::unbounded_channel::<ControlMessage>();
    // Bandwidth estimate flows transport -> capture-thread (latest value only).
    let (estimate_tx, estimate_rx) = tokio::sync::watch::channel(0u32);
    // Control messages from the viewer (only the latency probe uses them).
    let (ctrl_in_tx, ctrl_in_rx) = mpsc::unbounded_channel::<ControlMessage>();
    let probe_to_viewer = ctrl_out_tx.clone();
    // Disconnect from the app says goodbye to the viewer first.
    let bye_tx = ctrl_out_tx.clone();

    std::thread::Builder::new()
        .name("capture-encode".to_string())
        .spawn(move || {
            if let Err(e) =
                capture_encode_loop(capture, (width, height), video_tx, force_key_rx, ctrl_out_tx, estimate_rx)
            {
                // Without capture a host would still take viewers and their
                // passwords but never show a picture; better to stop and say so.
                eprintln!("ADdesk host: screen capture stopped for good ({e}); exiting");
                std::process::exit(3);
            }
        })?;

    let mut handles = HostHandles {
        video_rx,
        force_keyframe_tx: force_key_tx,
        // Replaced for each session (see `spawn_injector`).
        input_tx: mpsc::unbounded_channel().0,
        control_out_rx: ctrl_out_rx,
        control_in_tx: ctrl_in_tx,
        estimate_tx,
        max_bitrate_bps: bitrate::PROBE_CEILING,
        auth,
        identity: connect::identity()?,
        // Set per session below (unattended access can change).
        approval: None,
        peer_check: {
            let check = connect::peer_check("host", "viewer");
            let who = last_viewer.clone();
            std::sync::Arc::new(move |p: &addesk_core::auth::VerifiedPeer| {
                // Before the check, which remembers a new device.
                let info = app::ViewerInfo::of(p);
                check(p)?;
                if let Ok(mut w) = who.lock() {
                    *w = info;
                }
                Ok(())
            })
        },
        login: None,
    };

    let transport = move || -> Result<(), String> {
        let rt = tokio::runtime::Runtime::new().map_err(|e| e.to_string())?;
        rt.block_on(async move {
            // One viewer after another (a single one for the probe).
            let mut sessions: Box<dyn SessionSource> = match mode {
                HostMode::Lan | HostMode::ProbeLan => {
                    let listener = tokio::net::TcpListener::bind(std::net::SocketAddr::new(ip, SIGNALING_PORT))
                        .await
                        .map_err(|e| e.to_string())?;
                    report(app::HostEvent::Online(ip.to_string()));
                    Box::new(LanSessions(listener))
                }
                HostMode::Id | HostMode::Service => {
                    let identity = handles.identity.clone();
                    let id = connect::register(&identity).await?;
                    let server = connect::server_url()?;
                    let account = account_cli::account_line(identity.clone(), id.clone()).await;
                    let signaling = addesk_core::signal::worker::HostSignaling::connect(&server, identity, id.clone())
                        .await
                        .map_err(|e| connect::explain(&e, &server))?;
                    println!("ADdesk host: online via {server}");
                    println!("ADdesk host: ADdesk ID:            {}", id.grouped());
                    println!("ADdesk host: {account}");
                    println!("ADdesk host: on the other PC run:  addesk-desktop view {}", id.grouped());
                    println!("ADdesk host: waiting for viewers ...");
                    report(app::HostEvent::Online(id.grouped()));
                    Box::new(signaling)
                }
            };
            let mut new_password = false;
            loop {
                // A new password asked for by the app: only between sessions,
                // as the running session holds the current one.
                if std::mem::take(&mut new_password) {
                    let p = addesk_core::identity::connection_password().map_err(|e| e.to_string())?;
                    report(app::HostEvent::Password(group_password(&p)));
                    handles.auth.password = p;
                }
                let next = sessions.next();
                let next = match ui_commands.as_mut() {
                    None => next.await?,
                    Some(rx) => tokio::select! {
                        l = next => l?,
                        c = rx.recv() => match c {
                            Some(app::HostCommand::NewPassword) => {
                                new_password = true;
                                continue;
                            }
                            Some(app::HostCommand::Disconnect) => continue,
                            None => return Ok(()), // the app has closed
                        },
                    },
                };
                let Some(mut link) = next else {
                    return Err("the ADdesk server no longer accepts this host".into());
                };
                link.policy = connect::policy();
                // The app asks the person here first, unless unattended
                // access is on (the command-line host never asks).
                handles.approval = ask_first.as_ref().and_then(|a| a());
                // A fresh injector per session: when the session ends its
                // channel closes and every key still held is released.
                handles.input_tx = spawn_injector()?;
                let result = match ui_commands.as_mut() {
                    None => run_host_session(link, ip, (width, height), &mut handles).await,
                    Some(rx) => {
                        // Disconnect from the app drops the session.
                        let session = run_host_session(link, ip, (width, height), &mut handles);
                        tokio::pin!(session);
                        loop {
                            tokio::select! {
                                r = &mut session => break r,
                                c = rx.recv() => match c {
                                    Some(app::HostCommand::NewPassword) => new_password = true,
                                    Some(app::HostCommand::Disconnect) | None => {
                                        // Tell the viewer, give it a moment to arrive, then end.
                                        let _ = bye_tx.send(ControlMessage::Bye);
                                        let wait = std::time::Duration::from_millis(500);
                                        break tokio::time::timeout(wait, &mut session).await.unwrap_or(Ok(()));
                                    }
                                },
                            }
                        }
                    }
                };
                handles.input_tx = mpsc::unbounded_channel().0;
                report(app::HostEvent::SessionEnded);
                match result {
                    Ok(()) => println!("ADdesk host: session ended"),
                    Err(e) => println!("ADdesk host: session ended: {e}"),
                }
                if matches!(mode, HostMode::ProbeLan) {
                    return Ok(());
                }
                println!("ADdesk host: waiting for the next viewer ...");
            }
        })
    };

    #[cfg(windows)]
    if probe {
        // The window needs this thread; the transport runs beside it, and the
        // window closes when the session ends.
        std::thread::Builder::new().name("host-transport".to_string()).spawn(move || {
            if let Err(e) = transport() {
                eprintln!("ADdesk host: {e}");
            }
            let _ = slint::invoke_from_event_loop(|| {
                let _ = slint::quit_event_loop();
            });
        })?;
        run_probe_target(probe_to_viewer, ctrl_in_rx, (width, height))?;
        return Ok(());
    }
    drop(probe_to_viewer);
    // Control messages from the viewer: Ctrl+Alt+Del goes to the service.
    let sas_token = service_link.map(|l| l.token);
    std::thread::Builder::new().name("viewer-requests".to_string()).spawn(move || {
        let mut ctrl_in_rx = ctrl_in_rx;
        while let Some(msg) = ctrl_in_rx.blocking_recv() {
            if msg == ControlMessage::SecureAttention {
                match &sas_token {
                    Some(token) => {
                        use std::io::Write;
                        let mut out = std::io::stdout().lock();
                        let _ = writeln!(out, "{}", sas_request_line(token));
                        let _ = out.flush();
                    }
                    None => println!("ADdesk host: the viewer asked for Ctrl+Alt+Del; only the ADdesk service can send it"),
                }
            }
        }
    })?;
    transport()?;
    Ok(())
}

/// The X11 screen to share, with a clear message where there is none.
#[cfg(not(windows))]
fn x11_screen() -> Result<(u32, u32), Box<dyn std::error::Error>> {
    if addesk_capture::is_wayland_session() && std::env::var_os("ADDESK_FORCE_X11").is_none() {
        return Err(concat!(
            "this is a Wayland session. Sharing its screen needs Wayland support (planned); ",
            "for now, log in with an X11 (\"Xorg\") session. ADDESK_FORCE_X11=1 shares the X11 display ",
            "in DISPLAY anyway, but on Wayland that shows only X11 windows."
        )
        .into());
    }
    if std::env::var_os("DISPLAY").is_none() {
        return Err(concat!(
            "no X11 display: DISPLAY is not set. Run the host inside the desktop session ",
            "(or set DISPLAY, for example DISPLAY=:0)."
        )
        .into());
    }
    Ok(addesk_capture::x11_screen_size(None).map_err(|e| format!("cannot open the X11 display: {e}"))?)
}

/// How the host is reached.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HostMode {
    /// By ADdesk ID, through the signaling Worker (`host`).
    Id,
    /// By IP address on a LAN (`host-lan`).
    Lan,
    /// LAN, one session, with the latency probe's square (`probe-host`).
    ProbeLan,
    /// By ID, as the helper of the Windows service (`host --service`, phase
    /// 7): the service's identity and permanent password, following the
    /// login screen and UAC prompts, Ctrl+Alt+Del through the service.
    Service,
}

/// What the service hands its helper on stdin: the permanent password, then
/// the token that marks the helper's requests to the service.
struct ServiceLink {
    password: String,
    token: String,
}

#[cfg_attr(not(windows), allow(dead_code))]
fn read_service_link() -> Result<ServiceLink, Box<dyn std::error::Error>> {
    let mut lines = std::io::stdin().lines();
    let mut next = || -> Result<String, Box<dyn std::error::Error>> {
        Ok(lines.next().ok_or("the service gave no password and token on stdin")??.trim_end().to_string())
    };
    let password = next()?;
    let token = next()?;
    if password.is_empty() || token.len() < 16 {
        return Err("the service's password or token is missing".into());
    }
    Ok(ServiceLink { password, token })
}

/// The line the helper prints to ask the service for Ctrl+Alt+Del. Only the
/// service knows the token, so no one else can forge it.
pub fn sas_request_line(token: &str) -> String {
    format!("ADDESK-SAS {token}")
}

/// Where the host's viewers come from, one session at a time.
trait SessionSource: Send {
    fn next(&mut self) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Option<addesk_core::signal::SignalLink>, String>> + Send + '_>>;
}

struct LanSessions(tokio::net::TcpListener);

impl SessionSource for LanSessions {
    fn next(&mut self) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Option<addesk_core::signal::SignalLink>, String>> + Send + '_>> {
        Box::pin(async move { addesk_core::signal::lan::accept(&self.0).await.map(Some).map_err(|e| e.to_string()) })
    }
}

impl SessionSource for addesk_core::signal::worker::HostSignaling {
    fn next(&mut self) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Option<addesk_core::signal::SignalLink>, String>> + Send + '_>> {
        Box::pin(async move { Ok(self.next_session().await) })
    }
}

/// Starts a thread that applies one session's mouse and keyboard on this
/// machine. When the returned sender is dropped, every key and button still
/// held is released, so nothing is left stuck down.
#[cfg(windows)]
fn spawn_injector() -> Result<tokio::sync::mpsc::UnboundedSender<addesk_core::proto::InputEvent>, String> {
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<addesk_core::proto::InputEvent>();
    std::thread::Builder::new()
        .name("inject".to_string())
        .spawn(move || {
            use addesk_input::{InputInjector, WinInjector};
            // The service's helper follows the login screen and UAC prompts.
            let mut injector = if addesk_capture::desktop::follows_input_desktop() {
                WinInjector::following_input_desktop()
            } else {
                WinInjector::new()
            };
            while let Some(event) = rx.blocking_recv() {
                if let Err(e) = injector.inject(event) {
                    eprintln!("inject: {e}");
                }
            }
            injector.release_all();
        })
        .map_err(|e| e.to_string())?;
    Ok(tx)
}

/// Linux: the same over XTEST on the X11 display.
#[cfg(not(windows))]
fn spawn_injector() -> Result<tokio::sync::mpsc::UnboundedSender<addesk_core::proto::InputEvent>, String> {
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<addesk_core::proto::InputEvent>();
    let mut injector = addesk_input::X11Injector::new(None).map_err(|e| e.to_string())?;
    std::thread::Builder::new()
        .name("inject".to_string())
        .spawn(move || {
            use addesk_input::InputInjector;
            while let Some(event) = rx.blocking_recv() {
                if let Err(e) = injector.inject(event) {
                    eprintln!("inject: {e}");
                }
            }
            injector.release_all();
        })
        .map_err(|e| e.to_string())?;
    Ok(tx)
}

/// How long the screen must be unchanged before the sharp frame is sent.
const SHARPEN_AFTER: std::time::Duration = std::time::Duration::from_millis(400);

/// The host's capture source: DXGI, optionally refusing capture inside a time
/// window to test recovery without locking the PC:
/// `ADDESK_SIMULATE_CAPTURE_DENIED=<start>-<end>` (milliseconds after the host
/// starts). Inside the window an open capture reports `AccessLost` and new
/// ones are refused, as on a lock screen.
#[cfg(windows)]
struct HostSource {
    started: std::time::Instant,
    denied: Option<(std::time::Duration, std::time::Duration)>,
}

#[cfg(windows)]
impl HostSource {
    fn from_env() -> Self {
        use std::time::Duration;
        let denied = std::env::var("ADDESK_SIMULATE_CAPTURE_DENIED").ok().and_then(|v| {
            let (a, b) = v.split_once('-')?;
            Some((
                Duration::from_millis(a.trim().parse().ok()?),
                Duration::from_millis(b.trim().parse().ok()?),
            ))
        });
        if let Some((a, b)) = denied {
            println!(
                "ADdesk host: simulating refused capture from {} ms to {} ms",
                a.as_millis(),
                b.as_millis()
            );
        }
        Self {
            started: std::time::Instant::now(),
            denied,
        }
    }

    fn in_window(
        started: std::time::Instant,
        denied: Option<(std::time::Duration, std::time::Duration)>,
    ) -> bool {
        denied.is_some_and(|(a, b)| (a..b).contains(&started.elapsed()))
    }
}

/// A [`DxgiCapturer`](addesk_capture::DxgiCapturer) that reports `AccessLost`
/// inside the simulated window.
#[cfg(windows)]
struct HostCapturer {
    inner: addesk_capture::DxgiCapturer,
    started: std::time::Instant,
    denied: Option<(std::time::Duration, std::time::Duration)>,
}

#[cfg(windows)]
impl addesk_capture::ScreenCapturer for HostCapturer {
    fn next_frame(
        &mut self,
        timeout: std::time::Duration,
    ) -> Result<addesk_capture::Frame, addesk_capture::CaptureError> {
        if HostSource::in_window(self.started, self.denied) {
            return Err(addesk_capture::CaptureError::AccessLost);
        }
        self.inner.next_frame(timeout)
    }
}

#[cfg(windows)]
impl addesk_capture::resilient::CaptureSource for HostSource {
    type Capturer = HostCapturer;
    fn open(&mut self) -> Result<HostCapturer, addesk_capture::CaptureError> {
        if Self::in_window(self.started, self.denied) {
            return Err(addesk_capture::CaptureError::Unavailable(
                "simulated (ADDESK_SIMULATE_CAPTURE_DENIED)".into(),
            ));
        }
        Ok(HostCapturer {
            inner: addesk_capture::DxgiCapturer::new()?,
            started: self.started,
            denied: self.denied,
        })
    }
    fn first_picture(
        &mut self,
        c: &mut HostCapturer,
    ) -> Result<addesk_capture::Frame, addesk_capture::CaptureError> {
        let (w, h) = c.inner.size();
        addesk_capture::grab_screen_gdi(w, h)
    }
}

/// What happened to a frame offered to the transport.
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
/// - Capture goes through [`ResilientCapture`](addesk_capture::resilient::ResilientCapture):
///   if Windows refuses it (lock screen, display off, disconnected session) or
///   drops it, the host keeps the last picture, retries, and resumes with a
///   key frame when the screen is back. It never exits over that. If the
///   resolution changed meanwhile, a new `ScreenInfo` goes to the viewer.
/// - The first picture after (re)starting comes from a GDI grab, because DXGI
///   only reports changes: on a still screen a viewer would otherwise see
///   nothing.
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
///   high-bitrate key frame, so text sharpens when you stop moving â€” but only
///   if the link can carry it quickly ([`bitrate::sharp_allowed`]).
/// - Owed key frames go out even on a still screen (re-encoding the last
///   frame), retried every 100 ms until there is room.
/// - About once a second, `HostStats` go to the viewer for its overlay.
fn capture_encode_loop<S: addesk_capture::resilient::CaptureSource>(
    mut capture: addesk_capture::resilient::ResilientCapture<S>,
    mut announced: (u32, u32),
    video_tx: tokio::sync::mpsc::Sender<Vec<u8>>,
    mut force_key_rx: tokio::sync::mpsc::UnboundedReceiver<()>,
    stats_tx: tokio::sync::mpsc::UnboundedSender<addesk_core::proto::ControlMessage>,
    mut estimate_rx: tokio::sync::watch::Receiver<u32>,
) -> Result<(), Box<dyn std::error::Error>> {
    use addesk_capture::resilient::Captured;
    use addesk_capture::Frame;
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

    // `last` is the newest picture of the screen (none until capture first
    // works); `dirty` means it has not been sent yet; `need_key` means the next
    // frame sent must be a key frame.
    let mut last: Option<Frame> = None;
    let mut dirty = false;
    let mut need_key = true;
    // For logging once per change of state, not on every retry.
    #[derive(PartialEq)]
    enum Screen {
        Starting,
        Capturing,
        Unavailable,
    }
    let mut screen = Screen::Starting;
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
            if verbose {
                eprintln!("host: key frame asked for");
            }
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

        // Only a fatal capture error ends the loop; refusals are retried inside.
        let captured = match capture.next(Duration::from_millis(100))? {
            // ADDESK_SIMULATE_STILL=1 ignores every change DXGI reports, which
            // is what a perfectly still screen looks like (for testing on a PC
            // whose screen never stops moving).
            Captured::Changed(_) if simulate_still => Captured::Unchanged,
            other => other,
        };
        match captured {
            Captured::Fresh(frame) => {
                if screen == Screen::Unavailable {
                    println!("ADdesk host: screen available again; resuming");
                }
                if verbose {
                    eprintln!("host: fresh picture from a GDI grab ({}x{})", frame.width, frame.height);
                }
                screen = Screen::Capturing;
                if (frame.width, frame.height) != announced {
                    announced = (frame.width, frame.height);
                    println!("ADdesk host: screen is now {}x{}", frame.width, frame.height);
                    let _ = stats_tx.send(ControlMessage::ScreenInfo {
                        width: frame.width,
                        height: frame.height,
                    });
                }
                last = Some(frame);
                dirty = true;
                need_key = true;
                last_change = Instant::now();
                sharpened = false;
            }
            Captured::Changed(frame) => {
                let unchanged = last
                    .as_ref()
                    .is_some_and(|l| l.width == frame.width && l.data == frame.data);
                if !unchanged {
                    last = Some(frame);
                    dirty = true;
                    last_change = Instant::now();
                    sharpened = false;
                }
            }
            Captured::Unchanged => {}
            Captured::Unavailable => {
                if screen != Screen::Unavailable {
                    println!(
                        "ADdesk host: screen unavailable ({}); keeping the last picture and retrying",
                        capture.reason().unwrap_or("unknown reason")
                    );
                    screen = Screen::Unavailable;
                }
            }
        }

        // Send whatever is owed: a new picture, or a key frame.
        if let Some(last) = last.as_ref().filter(|_| dirty || need_key) {
            let sent = offer(&mut encoder, last, need_key, &mut win)?;
            if verbose && need_key {
                eprintln!("host: key frame offered: {sent:?}");
            }
            match sent {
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
        } else if let Some(last) = last.as_ref().filter(|_| {
            !sharpened
                && last_change.elapsed() >= SHARPEN_AFTER
                && bitrate::sharp_allowed(estimate, last_sharp_bytes)
        }) {
            // Still for a moment, and the link can take it: send one sharp key
            // frame, then go back to the normal bitrate. If there is no room,
            // or the link is too slow just now, try again next time round.
            encoder.set_bitrate(bitrate::sharp_bitrate(target))?;
            encoder.force_key_frame();
            let (bytes_before, t) = (win.bytes, Instant::now());
            let sent = offer(&mut encoder, last, true, &mut win)?;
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

/// Runs the viewer from the command line (`view`): asks for the password,
/// opens the session window and returns when it closes.
fn run_view_app(host_ip: connect::Target) -> Result<(), Box<dyn std::error::Error>> {
    let (password, login) = viewer_credentials()?;
    let _session = open_session(host_ip, password, login, std::rc::Rc::new(|| {
        let _ = slint::quit_event_loop();
    }))?;
    slint::run_event_loop_until_quit()?;
    Ok(())
}

/// Opens a session window and connects it to a host: the window shows the
/// decoded remote screen and sends mouse and keyboard back. The transport runs
/// on a tokio runtime on its own thread; a decode thread turns received frames
/// into images. Disconnect (or closing the window) ends the transport and
/// calls `on_close`. Used by `view` and by the app's Home.
pub(crate) fn open_session(
    host_ip: connect::Target,
    password: String,
    login: Option<addesk_core::transport::Login>,
    on_close: std::rc::Rc<dyn Fn()>,
) -> Result<MainWindow, Box<dyn std::error::Error>> {
    let target = host_ip.clone();
    let device_identity = connect::identity()?;
    use addesk_core::transport::ViewerHandles;
    use tokio::sync::mpsc;

    use addesk_core::proto::{InputEvent, MouseButton};
    use addesk_input::scancode::text_to_hid;

    let ui = MainWindow::new()?;
    ui.set_window_title(format!("ADdesk â€” {host_ip}").into());
    ui.set_device_label(format!("{host_ip}").into());
    ui.set_stats(format!("connecting to {host_ip} â€¦").into());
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

    // Full screen, Disconnect and closing the window.
    let w = ui.as_weak();
    ui.on_toggle_fullscreen(move || {
        if let Some(ui) = w.upgrade() {
            let full = !ui.window().is_fullscreen();
            ui.window().set_fullscreen(full);
            ui.set_fullscreen(full);
        }
    });
    let (cancel_tx, cancel_rx) = tokio::sync::oneshot::channel::<()>();
    let cancel = std::rc::Rc::new(std::cell::RefCell::new(Some(cancel_tx)));
    let end = {
        let w = ui.as_weak();
        let cancel = cancel.clone();
        move || {
            if let Some(tx) = cancel.borrow_mut().take() {
                let _ = tx.send(());
            }
            if let Some(ui) = w.upgrade() {
                let _ = ui.hide();
            }
            on_close();
        }
    };
    let end = std::rc::Rc::new(end);
    let e = end.clone();
    ui.on_disconnect(move || e());
    // Phase 7: Ctrl+Alt+Del on the other device (its ADdesk service sends it).
    let (viewer_ctrl_tx, viewer_ctrl_rx) = tokio::sync::mpsc::unbounded_channel::<addesk_core::proto::ControlMessage>();
    ui.on_secure_attention(move || {
        let _ = viewer_ctrl_tx.send(addesk_core::proto::ControlMessage::SecureAttention);
    });
    let e = end.clone();
    ui.window().on_close_requested(move || {
        e();
        slint::CloseRequestResponse::HideWindow
    });

    let (net_tx, net_rx) = mpsc::unbounded_channel();
    let (sample_tx, sample_rx) = std::sync::mpsc::channel();

    // Decode + display thread, and the stats thread that feeds the chip.
    let weak_stats = ui.as_weak();
    std::thread::Builder::new()
        .name("decode-display".to_string())
        .spawn(move || decode_display_loop(video_rx, sample_tx, weak))?;
    std::thread::Builder::new()
        .name("stats".to_string())
        .spawn(move || stats_loop(sample_rx, control_rx, net_rx, weak_stats))?;

    // The host's proof of identity puts the safety number in the title bar.
    let check = connect::peer_check("viewer", "host");
    let w = ui.as_weak();
    let peer_check: addesk_core::auth::PeerCheck = std::sync::Arc::new(move |p| {
        check(p)?;
        let label = format!("End-to-end encrypted Â· safety number {}", p.safety_number);
        let _ = w.upgrade_in_event_loop(move |ui| ui.set_secure_label(label.into()));
        Ok(())
    });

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
            let addr = target.clone();
            let session = run_viewer_to(
                addr,
                local_ip,
                ViewerHandles {
                    video_tx,
                    control_tx,
                    input_rx,
                    net_tx,
                    control_out_rx: viewer_ctrl_rx,
                    password: password.clone(),
                    network_change_rx: watch_network(local_ip),
                    identity: device_identity.clone(),
                    peer_check,
                    login,
                },
            );
            let result = rt.block_on(async move {
                tokio::select! {
                    r = session => Some(r),
                    _ = cancel_rx => None, // the user disconnected
                }
            });
            let msg = match result {
                None => return,
                Some(Ok(())) => {
                    eprintln!("viewer: the session has ended");
                    "The session has ended.".to_string()
                }
                Some(Err(e)) => {
                    eprintln!("viewer: connection ended: {e}");
                    format!("Connection ended: {e}")
                }
            };
            let _ = weak_err.upgrade_in_event_loop(move |ui| ui.set_ended(msg.into()));
        })?;

    ui.show()?;
    Ok(ui)
}

/// One decoded frame, reported by the decode thread to the stats thread.
struct FrameSample {
    encoded_bytes: usize,
    decode: std::time::Duration,
}

/// Receives encoded frames, decodes them, posts images to the UI thread, and
/// reports each frame to the stats thread.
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
                    .upgrade_in_event_loop(move |ui| {
                        ui.set_frame(slint::Image::from_rgba8(buf));
                        ui.set_notice("".into());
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

/// Merges frame samples, host control messages and network stats into the
/// overlay text about once a second. Also passes `ScreenInfo` to the UI, which
/// needs the remote size to map the pointer onto the picture.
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
            if let addesk_core::proto::ControlMessage::AwaitingApproval { timeout_s } = msg {
                let note = format!(
                    "The password was right. Waiting for the person at the other device to accept (up to {timeout_s} s)â€¦"
                );
                let _ = weak.upgrade_in_event_loop(move |ui| ui.set_notice(note.into()));
                continue;
            }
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

/// Types `text` and Enter on the host as key presses (US layout positions;
/// Shift for capitals and shifted symbols).
fn type_text(input: &tokio::sync::mpsc::UnboundedSender<addesk_core::proto::InputEvent>, text: &str) {
    use addesk_core::proto::InputEvent;
    use addesk_input::scancode::char_to_hid;
    const SHIFT: u16 = 0xE1;
    const ENTER: u16 = 0x28;
    let key = |hid_usage: u16, pressed: bool| {
        let _ = input.send(InputEvent::Key { hid_usage, pressed });
    };
    for c in text.chars() {
        let Some(hid) = char_to_hid(c) else { continue };
        let shifted = c.is_ascii_uppercase() || "~!@#$%^&*()_+{}|:\"<>?".contains(c);
        if shifted {
            key(SHIFT, true);
        }
        key(hid, true);
        key(hid, false);
        if shifted {
            key(SHIFT, false);
        }
    }
    key(ENTER, true);
    key(ENTER, false);
}

/// Connects as a viewer, decodes the first received frame, writes it to `path`
/// and returns. Used to verify the host->viewer path end to end without a window.
fn run_view_snapshot(
    host_ip: connect::Target,
    path: &str,
    typed: Option<String>,
) -> Result<(), Box<dyn std::error::Error>> {
    let (password, login) = viewer_credentials()?;
    let target = host_ip.clone();
    let device_identity = connect::identity()?;
    // `--cad` (phase 7): control messages to the host, for Ctrl+Alt+Del.
    let (ctrl_out_tx, ctrl_out_rx) = tokio::sync::mpsc::unbounded_channel::<addesk_core::proto::ControlMessage>();
    let cad_tx = std::env::args().any(|a| a == "--cad").then_some(ctrl_out_tx);
    use addesk_codec::{H264Decoder, VideoDecoder};
    use addesk_core::transport::ViewerHandles;
    use std::time::Duration;
    use tokio::sync::mpsc;

    let local_ip = local_ipv4();
    let (video_tx, mut video_rx) = mpsc::unbounded_channel::<Vec<u8>>();
    let (control_tx, _control_rx) = mpsc::unbounded_channel();
    // No stats in snapshot mode; input only for `--type`.
    let (input_tx, input_rx) = mpsc::unbounded_channel();
    let (net_tx, _net_rx) = mpsc::unbounded_channel();
    let (done_tx, done_rx) = std::sync::mpsc::channel::<(u32, u32)>();

    // Decode thread: save the first decodable frame (or, with `--type`, the
    // latest one 2 s after typing), then signal done.
    let path_owned = path.to_string();
    std::thread::spawn(move || {
        use std::time::Instant;
        use tokio::sync::mpsc::error::TryRecvError;
        let mut decoder = match H264Decoder::new() {
            Ok(d) => d,
            Err(e) => {
                eprintln!("view-snapshot: decoder: {e}");
                return;
            }
        };
        let save = |frame: &addesk_capture::Frame| {
            let buf = bgra_frame_to_rgba_buffer(frame);
            if let Err(e) = image::save_buffer(
                &path_owned,
                buf.as_bytes(),
                frame.width,
                frame.height,
                image::ExtendedColorType::Rgba8,
            ) {
                eprintln!("view-snapshot: save: {e}");
                return false;
            }
            let _ = done_tx.send((frame.width, frame.height));
            true
        };
        let mut typing = typed;
        let mut typed_at: Option<Instant> = None;
        let mut latest = None;
        let mut cad = cad_tx;
        loop {
            match video_rx.try_recv() {
                Ok(data) => match decoder.decode(&data) {
                    Ok(Some(frame)) => {
                        // `--cad`: Ctrl+Alt+Del, and the picture 2 s later.
                        if let Some(tx) = cad.take() {
                            let _ = tx.send(addesk_core::proto::ControlMessage::SecureAttention);
                            println!("view-snapshot: sent Ctrl+Alt+Del");
                            typed_at = Some(Instant::now());
                        } else if let Some(text) = typing.take() {
                            type_text(&input_tx, &text);
                            println!("view-snapshot: typed {text:?} and Enter");
                            typed_at = Some(Instant::now());
                        } else if typed_at.is_none() {
                            save(&frame);
                            return;
                        }
                        latest = Some(frame);
                    }
                    Ok(None) => {}
                    Err(e) => eprintln!("view-snapshot: decode: {e}"),
                },
                Err(TryRecvError::Empty) => {
                    if let (Some(t), Some(frame)) = (typed_at, &latest) {
                        if t.elapsed() >= Duration::from_secs(2) {
                            save(frame);
                            return;
                        }
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(TryRecvError::Disconnected) => return,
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
        let addr = target.clone();
        if let Err(e) = rt.block_on(run_viewer_to(
            addr,
            local_ip,
            ViewerHandles {
                video_tx,
                control_tx,
                input_rx,
                net_tx,
                control_out_rx: ctrl_out_rx,
                password: password.clone(),
                network_change_rx: tokio::sync::mpsc::unbounded_channel().1,
                identity: device_identity.clone(),
                peer_check: connect::peer_check("viewer", "host"),
                login,
            },
        )) {
            eprintln!("view-snapshot: {e}");
        }
    });

    // Long enough for the person at the host to answer a request (30 s).
    let started = std::time::Instant::now();
    match done_rx.recv_timeout(Duration::from_secs(60)) {
        Ok((w, h)) => {
            println!(
                "view-snapshot: saved {w}x{h} decoded frame to {path} ({:.1} s after starting)",
                started.elapsed().as_secs_f64()
            );
            Ok(())
        }
        Err(_) => {
            eprintln!("view-snapshot: no frame received within 60 s");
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

/// Where the probe square goes on the host (physical pixels, primary monitor).
#[cfg(windows)]
const PROBE_X: i32 = 160;
#[cfg(windows)]
const PROBE_Y: i32 = 160;

/// The host side of the latency probe (`addesk-desktop probe-host`): shows the
/// probe square on this screen and runs it until the session ends.
///
/// The square is frameless and always on top. It flips black/white when
/// clicked. It tells the viewer where it is (`ProbeTarget`), reports each click
/// the moment it arrives (`ProbeClicked`), and grows and animates while the
/// viewer asks for the motion phase (`ProbeMotion`). Runs on the main thread
/// (a window needs it); the transport runs on another.
#[cfg(windows)]
fn run_probe_target(
    to_viewer: tokio::sync::mpsc::UnboundedSender<addesk_core::proto::ControlMessage>,
    mut from_viewer: tokio::sync::mpsc::UnboundedReceiver<addesk_core::proto::ControlMessage>,
    screen: (u32, u32),
) -> Result<(), Box<dyn std::error::Error>> {
    use addesk_core::proto::ControlMessage;
    use std::time::Duration;

    let ui = ProbeWindow::new()?;
    ui.window().set_position(slint::PhysicalPosition::new(PROBE_X, PROBE_Y));
    {
        let tx = to_viewer.clone();
        ui.on_clicked_at(move || {
            let _ = tx.send(ControlMessage::ProbeClicked);
        });
    }

    // Once the window is up, tell the viewer where its centre is.
    {
        let weak = ui.as_weak();
        let tx = to_viewer.clone();
        slint::Timer::single_shot(Duration::from_millis(300), move || {
            let Some(ui) = weak.upgrade() else { return };
            let (p, s) = (ui.window().position(), ui.window().size());
            let (cx, cy) = (p.x + s.width as i32 / 2, p.y + s.height as i32 / 2);
            if cx < 0 || cy < 0 || cx as u32 >= screen.0 || cy as u32 >= screen.1 {
                eprintln!("probe-host: the square at ({cx}, {cy}) is off the captured {}x{} screen", screen.0, screen.1);
            }
            println!("probe-host: probe square centre at ({cx}, {cy})");
            let _ = tx.send(ControlMessage::ProbeTarget {
                x: cx.max(0) as u32,
                y: cy.max(0) as u32,
            });
        });
    }

    // Apply the viewer's commands.
    {
        let weak = ui.as_weak();
        std::thread::spawn(move || {
            while let Some(msg) = from_viewer.blocking_recv() {
                if let ControlMessage::ProbeMotion { on } = msg {
                    let _ = weak.upgrade_in_event_loop(move |ui| {
                        ui.set_big(on);
                        ui.set_animate(on);
                    });
                }
            }
        });
    }

    ui.run()?;
    Ok(())
}

/// Measures click-to-picture latency and frame rate (tasks 6.2 / 6.4), on one
/// PC or across two.
///
/// Run `addesk-desktop probe-host` on the host PC first: a normal host that
/// also shows a small square on its own screen. Then run this on the viewer PC
/// (the same PC works too). This side has no window. It connects as a viewer,
/// learns where the square is (`ProbeTarget`), and repeatedly clicks it
/// **through the real input path**: viewer -> WebRTC -> host `SendInput` ->
/// the square flips colour -> capture -> encode -> WebRTC -> decode here. It
/// watches the square's pixels in the decoded video. Per trial:
///
/// - **total**: click sent -> flip visible in a decoded frame. Exact: both ends
///   on this PC's clock. (Excludes the viewer's display scan-out.)
/// - **input** and **video**: the two halves, *estimated*. The host reports
///   when a click reaches the square (`ProbeClicked`); that report's arrival,
///   minus half the round-trip time, estimates the input half. The two PCs'
///   clocks are not compared directly.
///
/// Then a motion phase: the host enlarges the square and animates it every
/// frame for a few seconds, and the probe reports the frame rate it receives,
/// the host's encode time and bitrate, and the round-trip time.
///
/// Note: it moves the host PC's pointer onto the square and clicks it.
#[cfg(windows)]
fn run_latency_probe(host_ip: connect::Target) -> Result<(), Box<dyn std::error::Error>> {
    let password = viewer_password()?;
    let target = host_ip.clone();
    let device_identity = connect::identity()?;
    use addesk_codec::{H264Decoder, VideoDecoder};
    use addesk_core::proto::{ControlMessage, InputEvent, MouseButton};
    use addesk_core::transport::{NetStats, ViewerHandles};
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};
    use tokio::sync::mpsc;

    const TRIALS: usize = 20;

    let local_ip = local_ipv4();
    let (video_tx, mut video_rx) = mpsc::unbounded_channel::<Vec<u8>>();
    let (control_tx, mut control_rx) = mpsc::unbounded_channel::<ControlMessage>();
    let (input_tx, input_rx) = mpsc::unbounded_channel::<InputEvent>();
    let (net_tx, mut net_rx) = mpsc::unbounded_channel::<NetStats>();
    let (to_host_tx, to_host_rx) = mpsc::unbounded_channel::<ControlMessage>();

    // Pixel to watch in the decoded video (set once the host says where).
    let watch_x = Arc::new(AtomicU32::new(u32::MAX));
    let watch_y = Arc::new(AtomicU32::new(u32::MAX));
    // Decode thread -> controller: (when decoded, luma at the pixel, size).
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
        let addr = target.clone();
        if let Err(e) = rt.block_on(run_viewer_to(
            addr,
            local_ip,
            ViewerHandles {
                video_tx,
                control_tx,
                input_rx,
                net_tx,
                control_out_rx: to_host_rx,
                password: password.clone(),
                network_change_rx: tokio::sync::mpsc::unbounded_channel().1,
                identity: device_identity.clone(),
                peer_check: connect::peer_check("viewer", "host"),
                login: None,
            },
        )) {
            eprintln!("probe: connection ended: {e}");
        }
    });

    // Everything the host and the network tell us, folded in as it arrives.
    #[derive(Default)]
    struct Heard {
        screen: Option<(u32, u32)>,
        target: Option<(u32, u32)>,
        clicked: Option<Instant>,
        rtt_ms: Option<f32>,
        host: Vec<(f32, f32, u32)>,
        rates: Option<(u32, u32)>,
        rtts: Vec<f32>,
    }
    let mut heard = Heard::default();
    let mut pump = |heard: &mut Heard| {
        while let Ok(msg) = control_rx.try_recv() {
            match msg {
                ControlMessage::ScreenInfo { width, height } => heard.screen = Some((width, height)),
                ControlMessage::ProbeTarget { x, y } => heard.target = Some((x, y)),
                ControlMessage::ProbeClicked => heard.clicked = Some(Instant::now()),
                ControlMessage::HostStats { fps, encode_ms, kbps, target_kbps, estimate_kbps } => {
                    heard.host.push((fps, encode_ms, kbps));
                    heard.rates = Some((target_kbps, estimate_kbps));
                }
                _ => {}
            }
        }
        while let Ok(n) = net_rx.try_recv() {
            if let Some(r) = n.rtt_ms {
                heard.rtt_ms = Some(r);
                heard.rtts.push(r);
            }
        }
    };

    let result = (|| -> Result<String, String> {
        // 1. Wait for the screen size and the square's position.
        let deadline = Instant::now() + Duration::from_secs(20);
        let ((rw, rh), (cx, cy)) = loop {
            pump(&mut heard);
            if let (Some(s), Some(t)) = (heard.screen, heard.target) {
                break (s, t);
            }
            if Instant::now() > deadline {
                return Err(match heard.screen {
                    None => format!("no connection to {host_ip} â€” is `addesk-desktop probe-host` running there?"),
                    Some(_) => "connected, but the host shows no probe square â€” run `addesk-desktop probe-host` (not `host`) on the host PC".into(),
                });
            }
            std::thread::sleep(Duration::from_millis(20));
        };
        if cx >= rw || cy >= rh {
            return Err(format!("probe square at ({cx}, {cy}) is not on the {rw}x{rh} shared screen"));
        }
        watch_x.store(cx, Ordering::Relaxed);
        watch_y.store(cy, Ordering::Relaxed);
        let (fx, fy) = (cx as f32 / rw as f32, cy as f32 / rh as f32);

        // 2. Let the video settle, and read the square's current colour.
        let mut state = -1.0f32;
        let settle = Instant::now() + Duration::from_millis(1500);
        while Instant::now() < settle {
            if let Ok((_, luma, _)) = seen_rx.recv_timeout(Duration::from_millis(50)) {
                if luma >= 0.0 {
                    state = luma;
                }
            }
            pump(&mut heard);
        }
        if state < 0.0 {
            return Err("no video frames showing the probe square".into());
        }

        // 3. Click trials.
        let pause_ms: u64 = std::env::var("ADDESK_PROBE_PAUSE_MS").ok().and_then(|s| s.parse().ok()).unwrap_or(250);
        let mut totals = Vec::new();
        let mut inputs = Vec::new();
        let mut videos = Vec::new();
        let mut misses = 0;
        for _ in 0..TRIALS {
            while seen_rx.try_recv().is_ok() {}
            pump(&mut heard);
            heard.clicked = None;
            let want_bright = state < 128.0;
            let t0 = Instant::now();
            let _ = input_tx.send(InputEvent::MouseMove { x: fx, y: fy });
            let _ = input_tx.send(InputEvent::MouseButton { button: MouseButton::Left, pressed: true });
            let _ = input_tx.send(InputEvent::MouseButton { button: MouseButton::Left, pressed: false });
            let deadline = t0 + Duration::from_secs(2);
            let mut hit = None;
            while Instant::now() < deadline {
                pump(&mut heard);
                if let Ok((t, luma, _)) = seen_rx.recv_timeout(Duration::from_millis(5)) {
                    if (want_bright && luma > 180.0) || (!want_bright && luma >= 0.0 && luma < 75.0) {
                        hit = Some((t, luma));
                        break;
                    }
                }
            }
            match hit {
                Some((t1, luma)) => {
                    state = luma;
                    let total = t1 - t0;
                    totals.push(total);
                    // Wait briefly for the host's click report if it is late.
                    let wait = Instant::now() + Duration::from_millis(200);
                    while heard.clicked.is_none() && Instant::now() < wait {
                        pump(&mut heard);
                        std::thread::sleep(Duration::from_millis(1));
                    }
                    if let Some(ack) = heard.clicked {
                        // The report took about half a round trip to come back.
                        let half_rtt = Duration::from_secs_f32(heard.rtt_ms.unwrap_or(0.0) / 2000.0);
                        let input = ack.saturating_duration_since(t0).saturating_sub(half_rtt);
                        inputs.push(input);
                        videos.push(total.saturating_sub(input));
                    }
                }
                None => misses += 1,
            }
            // Pause, so each trial starts from a still screen. Longer than the
            // host's 400 ms still delay makes every click follow a sharp frame.
            let pause_end = Instant::now() + Duration::from_millis(pause_ms);
            while Instant::now() < pause_end {
                pump(&mut heard);
                std::thread::sleep(Duration::from_millis(5));
            }
            while seen_rx.try_recv().is_ok() {}
        }
        if totals.is_empty() {
            return Err(format!("none of {TRIALS} clicks showed up in the video"));
        }

        // 4. Motion phase: the host animates a large window every frame.
        let _ = to_host_tx.send(ControlMessage::ProbeMotion { on: true });
        std::thread::sleep(Duration::from_millis(1500)); // warm up
        while seen_rx.try_recv().is_ok() {}
        pump(&mut heard);
        heard.host.clear();
        heard.rtts.clear();
        if let Some(path) = std::env::var_os("ADDESK_PROBE_DUMP") {
            *dump_path.lock().unwrap() = Some(path.to_string_lossy().into_owned());
        }
        let motion_start = Instant::now();
        let (mut frames, mut bytes) = (0u32, 0u64);
        while motion_start.elapsed() < Duration::from_secs(5) {
            if let Ok((_, _, n)) = seen_rx.recv_timeout(Duration::from_millis(50)) {
                frames += 1;
                bytes += n as u64;
            }
            pump(&mut heard);
        }
        let secs = motion_start.elapsed().as_secs_f64();
        let _ = to_host_tx.send(ControlMessage::ProbeMotion { on: false });
        std::thread::sleep(Duration::from_millis(200)); // let the stop go out

        // 5. Report.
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
        let host_line = if heard.host.is_empty() {
            "host    n/a".to_string()
        } else {
            let n = heard.host.len() as f32;
            let fps = heard.host.iter().map(|h| h.0).sum::<f32>() / n;
            let enc = heard.host.iter().map(|h| h.1).sum::<f32>() / n;
            let kbps = heard.host.iter().map(|h| h.2 as f32).sum::<f32>() / n;
            format!("host    {fps:.1} fps encoded   encode {enc:.1} ms/frame   {:.1} Mbps", kbps / 1000.0)
        };
        let rate_line = match heard.rates {
            Some((t, e)) => format!(
                "bitrate encoder target {:.1} Mbps, estimate {:.1} Mbps (at the end)",
                t as f64 / 1000.0,
                e as f64 / 1000.0
            ),
            None => "bitrate n/a".to_string(),
        };
        let rtt_line = if heard.rtts.is_empty() {
            "network RTT n/a".to_string()
        } else {
            heard.rtts.sort_by(|a, b| a.partial_cmp(b).unwrap());
            format!("network RTT median {:.2} ms", heard.rtts[heard.rtts.len() / 2])
        };
        Ok(format!(
            "host    {host_ip}, screen {rw}x{rh}, probe square at ({cx}, {cy}), {pause_ms} ms between clicks\n\
             clicks  {} of {TRIALS} seen ({misses} missed)\n\
             {}\n{}\n{}\n\
             (input/video are estimates: host click report minus half the round trip)\n\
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
            Ok(())
        }
        Err(e) => {
            eprintln!("latency-probe: FAILED: {e}");
            std::process::exit(1);
        }
    }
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
fn run_latency_probe(_host_ip: connect::Target) -> Result<(), Box<dyn std::error::Error>> {
    eprintln!("latency-probe is Windows-only in phase 1");
    std::process::exit(1);
}

#[cfg(not(windows))]
fn run_inject_selftest() -> Result<(), Box<dyn std::error::Error>> {
    eprintln!("inject-selftest is Windows-only in phase 1");
    std::process::exit(1);
}


#[cfg(not(windows))]
fn run_snapshot(_path: &str) -> Result<(), Box<dyn std::error::Error>> {
    eprintln!("snapshot needs the Windows DXGI capturer; not available on this platform yet");
    std::process::exit(1);
}


