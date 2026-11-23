//! The desktop app (UI 1, docs/ui-tasks.md): Home, the session window and the
//! being-controlled bar, on top of the same host and viewer as the
//! command-line modes.

use crate::{ControlledBar, HomeWindow, MainWindow, RecentDevice, RequestDialog};
use slint::ComponentHandle;

/// `ui-snapshot <home|password|session|ended|bar> <file.png>`: shows one
/// screen with sample data, saves what Slint drew, and exits. For checking
/// the look without driving the window.
pub fn ui_snapshot(screen: &str, path: &str) -> Result<(), Box<dyn std::error::Error>> {
    let recent = || {
        std::rc::Rc::new(slint::VecModel::from(vec![
            RecentDevice { id: "731 204 558".into(), note: "Verified".into(), verified: true },
            RecentDevice { id: "905 667 120".into(), note: "Known".into(), verified: false },
        ]))
        .into()
    };
    type Shot = Result<slint::SharedPixelBuffer<slint::Rgba8Pixel>, slint::PlatformError>;
    let snapshot: Box<dyn Fn() -> Shot> = match screen {
        "home" | "password" | "login" => {
            let w = HomeWindow::new()?;
            w.set_my_id("482 913 067".into());
            w.set_password("k7m2 p9xq".into());
            w.set_host_state("ok".into());
            w.set_host_status("Online. Anyone with your ID and this password can connect.".into());
            w.set_recent(recent());
            if screen != "home" {
                w.set_prompt_id("731 204 558".into());
                w.set_own_session(screen == "login");
                if screen == "login" {
                    w.set_prompt_account("alice".into());
                }
                w.set_prompt_open(true);
            }
            w.window().set_size(slint::LogicalSize::new(1180.0, 760.0));
            w.show()?;
            Box::new(move || w.window().take_snapshot())
        }
        "session" | "ended" => {
            let w = MainWindow::new()?;
            w.set_device_label("ID 731 204 558".into());
            w.set_secure_label("End-to-end encrypted · safety number 44912 80049 17899 24834 02937".into());
            w.set_stats("Direct · 28 ms · 30 fps · 4.2 Mbps".into());
            if screen == "ended" {
                w.set_ended("Connection ended: the password was wrong.".into());
            }
            w.window().set_size(slint::LogicalSize::new(1280.0, 800.0));
            w.show()?;
            Box::new(move || w.window().take_snapshot())
        }
        "request" => {
            let w = RequestDialog::new()?;
            w.set_who("ID 318 442 976".into());
            w.set_known("First connection from this device".into());
            w.set_safety_number("44912 80049 17899 24834 02937".into());
            w.set_seconds_left(27);
            w.show()?;
            Box::new(move || w.window().take_snapshot())
        }
        "bar" => {
            let w = ControlledBar::new()?;
            w.set_who("ID 318 442 976".into());
            w.set_elapsed("12:04".into());
            w.show()?;
            Box::new(move || w.window().take_snapshot())
        }
        other => return Err(format!("unknown screen `{other}`: home, password, session, ended, request or bar").into()),
    };
    let path = path.to_string();
    let result = std::rc::Rc::new(std::cell::RefCell::new(None));
    let r = result.clone();
    slint::Timer::single_shot(std::time::Duration::from_millis(700), move || {
        let shot = snapshot().map_err(|e| e.to_string()).and_then(|buf| {
            image::save_buffer(&path, buf.as_bytes(), buf.width(), buf.height(), image::ExtendedColorType::Rgba8)
                .map(|_| (buf.width(), buf.height()))
                .map_err(|e| e.to_string())
        });
        *r.borrow_mut() = Some(shot);
        let _ = slint::quit_event_loop();
    });
    slint::run_event_loop_until_quit()?;
    match result.borrow_mut().take() {
        Some(Ok((w, h))) => {
            println!("ui-snapshot: saved {w}x{h}");
            Ok(())
        }
        Some(Err(e)) => Err(format!("ui-snapshot: {e}").into()),
        None => Err("ui-snapshot: nothing drawn".into()),
    }
}

/// Who is asking to connect, as the request dialog shows it.
#[derive(Debug, Clone, Default)]
pub struct ViewerInfo {
    /// "ID 318 442 976" (or a LAN device).
    pub who: String,
    /// "First connection from this device", "Known device", "Verified device".
    pub known: String,
    pub verified: bool,
    pub safety_number: String,
}

impl ViewerInfo {
    /// What this device knows about a verified peer (before the peer check
    /// remembers a new one).
    pub fn of(p: &addesk_core::auth::VerifiedPeer) -> Self {
        let Some(id) = &p.device_id else {
            return Self {
                who: "A device on your network".into(),
                known: String::new(),
                verified: false,
                safety_number: p.safety_number.clone(),
            };
        };
        let remembered = crate::connect::identity_dir()
            .ok()
            .and_then(|d| addesk_core::known_peers::KnownPeers::load(&d).ok())
            .and_then(|k| k.list().find(|(i, _)| i.as_str() == id.as_str()).map(|(_, p)| p.verified));
        let (known, verified) = match remembered {
            None => ("First connection from this device", false),
            Some(false) => ("Known device (connected before)", false),
            Some(true) => ("Verified device", true),
        };
        Self {
            who: format!("ID {}", id.grouped()),
            known: known.into(),
            verified,
            safety_number: p.safety_number.clone(),
        }
    }
}

/// What the host running inside the app reports to Home.
#[derive(Debug)]
pub enum HostEvent {
    /// The one-time password, grouped for reading.
    Password(String),
    /// Reachable: the ID (or, on a LAN, the address).
    Online(String),
    /// Someone passed the password check and now controls this device.
    Controlled(String),
    /// The session ended (or was disconnected).
    SessionEnded,
    /// The screen cannot be shared (no X11 display, Wayland, ...).
    Failed(String),
    /// Someone gave the right password: ask the person here (UI 2). The
    /// answer goes back on the channel; dropping it means no.
    Request(ViewerInfo, tokio::sync::oneshot::Sender<bool>),
}

/// What Home asks of the host.
#[derive(Debug, Clone, Copy)]
pub enum HostCommand {
    NewPassword,
    Disconnect,
}

/// The link between the host and the app.
pub struct HostUi {
    pub events: std::sync::mpsc::Sender<HostEvent>,
    pub commands: tokio::sync::mpsc::UnboundedReceiver<HostCommand>,
    /// Unattended access: the password alone lets someone in.
    pub unattended: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

/// The app's settings (`settings.json` beside the device identity).
fn settings_path() -> Option<std::path::PathBuf> {
    crate::connect::identity_dir().ok().map(|d| d.join("settings.json"))
}

/// Unattended access, off unless switched on.
fn load_unattended() -> bool {
    settings_path()
        .and_then(|p| std::fs::read_to_string(p).ok())
        .and_then(|t| serde_json::from_str::<serde_json::Value>(&t).ok())
        .and_then(|v| v.get("unattended").and_then(|u| u.as_bool()))
        .unwrap_or(false)
}

fn save_unattended(on: bool) -> Result<(), String> {
    let path = settings_path().ok_or("no settings folder")?;
    let mut v = std::fs::read_to_string(&path)
        .ok()
        .and_then(|t| serde_json::from_str::<serde_json::Value>(&t).ok())
        .filter(|v| v.is_object())
        .unwrap_or_else(|| serde_json::json!({}));
    v["unattended"] = serde_json::Value::Bool(on);
    std::fs::write(&path, serde_json::to_string_pretty(&v).map_err(|e| e.to_string())?).map_err(|e| e.to_string())
}

/// On Windows the program is a console program (for the command-line
/// modes). Started by double-click, it gets a console of its own: hide it.
#[cfg(windows)]
fn hide_own_console() {
    use windows::Win32::System::Console::{FreeConsole, GetConsoleProcessList};
    let mut ids = [0u32; 4];
    // SAFETY: plain Win32 calls on this process's console.
    unsafe {
        if GetConsoleProcessList(&mut ids) <= 1 {
            let _ = FreeConsole();
        }
    }
}

/// Recent devices: those whose key this device remembers, newest first.
fn recent_devices() -> slint::ModelRc<RecentDevice> {
    let mut list: Vec<(u64, RecentDevice)> = Vec::new();
    if let Ok(dir) = crate::connect::identity_dir() {
        if let Ok(known) = addesk_core::known_peers::KnownPeers::load(&dir) {
            for (id, peer) in known.list() {
                let shown = addesk_core::proto::signal::DeviceId::parse_typed(id)
                    .map(|d| d.grouped())
                    .unwrap_or_else(|_| id.clone());
                list.push((
                    peer.last_seen,
                    RecentDevice {
                        id: shown.into(),
                        note: if peer.verified { "Verified" } else { "Known" }.into(),
                        verified: peer.verified,
                    },
                ));
            }
        }
    }
    list.sort_by(|a, b| b.0.cmp(&a.0));
    let rows: Vec<RecentDevice> = list.into_iter().take(5).map(|(_, d)| d).collect();
    std::rc::Rc::new(slint::VecModel::from(rows)).into()
}

/// "m:ss" (or "h:mm:ss") since `t`.
fn elapsed(t: std::time::Instant) -> String {
    let s = t.elapsed().as_secs();
    if s >= 3600 {
        format!("{}:{:02}:{:02}", s / 3600, (s / 60) % 60, s % 60)
    } else {
        format!("{}:{:02}", s / 60, s % 60)
    }
}

/// The app: Home, with this device shared in the background (by ID), and
/// session windows opened from it. Returns when Home is closed.
pub fn run_app() -> Result<(), Box<dyn std::error::Error>> {
    #[cfg(windows)]
    hide_own_console();
    use std::cell::RefCell;
    use std::rc::Rc;

    let trace = std::env::var_os("ADDESK_APP_CHECK").is_some();
    if trace { println!("app-check: starting"); }
    let home = HomeWindow::new()?;
    home.set_recent(recent_devices());
    if trace { println!("app-check: home built"); }

    // The host, on its own thread, reporting here.
    let (event_tx, event_rx) = std::sync::mpsc::channel::<HostEvent>();
    let (command_tx, command_rx) = tokio::sync::mpsc::unbounded_channel::<HostCommand>();
    let failed = event_tx.clone();
    let unattended = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(load_unattended()));
    home.set_unattended(unattended.load(std::sync::atomic::Ordering::SeqCst));
    {
        let unattended = unattended.clone();
        home.on_unattended_changed(move |on| {
            unattended.store(on, std::sync::atomic::Ordering::SeqCst);
            if let Err(e) = save_unattended(on) {
                eprintln!("app: cannot save the setting: {e}");
            }
        });
    }
    std::thread::Builder::new().name("host".to_string()).spawn(move || {
        let ui = HostUi { events: event_tx, commands: command_rx, unattended };
        if let Err(e) = crate::run_host_app(crate::HostMode::Id, Some(ui)) {
            let _ = failed.send(HostEvent::Failed(e.to_string()));
        }
    })?;

    // The being-controlled bar, shown while a session runs.
    let bar = ControlledBar::new()?;
    let tx = command_tx.clone();
    bar.on_disconnect(move || {
        let _ = tx.send(HostCommand::Disconnect);
    });
    let tick = slint::Timer::default();
    {
        let bar = bar.as_weak();
        tick.start(slint::TimerMode::Repeated, std::time::Duration::from_secs(1), move || {
            if let (Some(t), Some(bar)) = (CONTROLLED_SINCE.get(), bar.upgrade()) {
                bar.set_elapsed(elapsed(t).into());
            }
        });
    }

    // The request dialog, shown when someone gave the right password.
    let request = RequestDialog::new()?;
    {
        let r = request.as_weak();
        request.on_accept(move || answer_request(&r, true));
        let r = request.as_weak();
        request.on_decline(move || answer_request(&r, false));
    }
    let countdown = slint::Timer::default();
    {
        let r = request.as_weak();
        countdown.start(slint::TimerMode::Repeated, std::time::Duration::from_secs(1), move || {
            let Some(r) = r.upgrade() else { return };
            if !r.window().is_visible() {
                return;
            }
            let left = r.get_seconds_left() - 1;
            r.set_seconds_left(left.max(0));
            if left <= 0 {
                answer_request(&r.as_weak(), false);
            }
        });
    }

    // Host events: a thread waits for each and applies it on the UI thread.
    // Started once the event loop runs: handing work to the UI thread fails
    // before that, and the first events (the password) come at once.
    {
        let home = home.as_weak();
        let bar = bar.as_weak();
        let request = request.as_weak();
        slint::Timer::single_shot(std::time::Duration::ZERO, move || {
            let spawned = std::thread::Builder::new().name("host-events".to_string()).spawn(move || {
                while let Ok(e) = event_rx.recv() {
                    let home = home.clone();
                    let bar = bar.clone();
                    let request = request.clone();
                    if slint::invoke_from_event_loop(move || apply_host_event(&home, &bar, &request, e)).is_err() {
                        return; // the app has closed
                    }
                }
            });
            if let Err(e) = spawned {
                eprintln!("app: cannot follow the host: {e}");
            }
        });
    }

    // Copy the ID.
    let clipboard = Rc::new(RefCell::new(arboard::Clipboard::new().ok()));
    {
        let home_w = home.as_weak();
        let clipboard = clipboard.clone();
        home.on_copy_id(move || {
            if let (Some(home), Some(cb)) = (home_w.upgrade(), clipboard.borrow_mut().as_mut()) {
                let _ = cb.set_text(home.get_my_id().replace(' ', ""));
            }
        });
    }
    let tx = command_tx.clone();
    home.on_new_password(move || {
        let _ = tx.send(HostCommand::NewPassword);
    });

    // Connect: check the ID, ask for the password, open the session.
    {
        let home_w = home.as_weak();
        home.on_connect(move |typed| {
            let Some(home) = home_w.upgrade() else { return };
            match crate::connect::Target::parse(typed.trim()) {
                Ok(t) => {
                    home.set_connect_error("".into());
                    let shown = match &t {
                        crate::connect::Target::Id(id) => id.grouped(),
                        crate::connect::Target::Lan(ip) => ip.to_string(),
                    };
                    home.set_prompt_id(shown.into());
                    home.set_prompt_open(true);
                }
                Err(_) => home.set_connect_error("Type the 9-digit ADdesk ID of the other device (or its IP address on your network).".into()),
            }
        });
    }
    let sessions: Rc<RefCell<Vec<(u64, MainWindow)>>> = Rc::new(RefCell::new(Vec::new()));
    let next_session = Rc::new(std::cell::Cell::new(0u64));
    // Opens a session window: the shared screen with a password, or (phase
    // 6) an own session with an account login.
    let open: Rc<dyn Fn(String, String, Option<addesk_core::transport::Login>)> = {
        let home_w = home.as_weak();
        let sessions = sessions.clone();
        Rc::new(move |id: String, password: String, login: Option<addesk_core::transport::Login>| {
            let Some(home) = home_w.upgrade() else { return };
            home.set_prompt_error("".into());
            home.set_prompt_open(false);
            let Ok(target) = crate::connect::Target::parse(&id) else { return };
            let n = next_session.get();
            next_session.set(n + 1);
            let on_close = {
                let sessions = sessions.clone();
                let home_w = home_w.clone();
                Rc::new(move || {
                    // Drop the window after this callback returns.
                    let sessions = sessions.clone();
                    let home_w = home_w.clone();
                    slint::Timer::single_shot(std::time::Duration::ZERO, move || {
                        sessions.borrow_mut().retain(|(k, _)| *k != n);
                        if let Some(home) = home_w.upgrade() {
                            home.set_recent(recent_devices());
                        }
                    });
                }) as Rc<dyn Fn()>
            };
            match crate::open_session(target, password, login, on_close) {
                Ok(w) => sessions.borrow_mut().push((n, w)),
                Err(e) => home.set_connect_error(format!("Could not open the session: {e}").into()),
            }
        })
    };
    {
        let home_w = home.as_weak();
        let open = open.clone();
        home.on_password_entered(move |id, password| {
            let Some(home) = home_w.upgrade() else { return };
            if password.trim().is_empty() {
                home.set_prompt_error("Type the password shown on the other device.".into());
                return;
            }
            open(id.to_string(), password.to_string(), None);
        });
    }
    {
        let home_w = home.as_weak();
        home.on_login_entered(move |id, account, password| {
            let Some(home) = home_w.upgrade() else { return };
            let account = account.trim().to_string();
            if account.is_empty() || password.is_empty() {
                home.set_prompt_error("Type the account name and its password.".into());
                return;
            }
            // The account password is for that device only: kept just for the
            // login, then wiped.
            let login = addesk_core::transport::Login { user: account, password: zeroize::Zeroizing::new(password.to_string()) };
            home.set_prompt_account("".into());
            open(id.to_string(), String::new(), Some(login));
        });
    }

    home.show()?;
    if trace { println!("app-check: home shown"); }
    let _check = app_check(&home, &bar, &request, &sessions);
    // Closing Home ends the app (and every session).
    home.window().on_close_requested(|| {
        let _ = slint::quit_event_loop();
        slint::CloseRequestResponse::HideWindow
    });
    slint::run_event_loop_until_quit()?;
    drop((tick, countdown));
    Ok(())
}

/// Answers the open request (if any) and closes the dialog.
fn answer_request(dialog: &slint::Weak<RequestDialog>, yes: bool) {
    if let Some(reply) = PENDING_REQUEST.take() {
        let _ = reply.send(yes);
    }
    if let Some(d) = dialog.upgrade() {
        let _ = d.hide();
    }
}

/// Puts a window in the middle of the main screen.
fn center_window(window: &slint::Window) {
    #[cfg(windows)]
    let screen = addesk_capture::primary_screen_size().ok();
    #[cfg(not(windows))]
    let screen = addesk_capture::x11_screen_size(None).ok();
    if let Some((w, h)) = screen {
        let size = window.size();
        let x = (w as i32 - size.width as i32) / 2;
        let y = (h as i32 - size.height as i32) / 2;
        window.set_position(slint::PhysicalPosition::new(x.max(0), y.max(0)));
    }
}

thread_local! {
    /// The answer channel of the open request (UI thread only).
    static PENDING_REQUEST: std::cell::Cell<Option<tokio::sync::oneshot::Sender<bool>>> = const { std::cell::Cell::new(None) };
    /// When the current incoming session started (UI thread only).
    static CONTROLLED_SINCE: std::cell::Cell<Option<std::time::Instant>> = const { std::cell::Cell::new(None) };
}

/// Applies one host event to Home and the bar.
fn apply_host_event(
    home: &slint::Weak<HomeWindow>,
    bar: &slint::Weak<ControlledBar>,
    request: &slint::Weak<RequestDialog>,
    e: HostEvent,
) {
    let (Some(home), Some(bar), Some(request)) = (home.upgrade(), bar.upgrade(), request.upgrade()) else { return };
    match e {
        HostEvent::Password(p) => home.set_password(p.into()),
        HostEvent::Online(id) => {
            home.set_my_id(id.into());
            home.set_host_state("ok".into());
            home.set_host_status("Online. Give your ID and password only to people you trust.".into());
        }
        HostEvent::Controlled(who) => {
            CONTROLLED_SINCE.set(Some(std::time::Instant::now()));
            bar.set_who(if who.is_empty() { "Someone".into() } else { who.into() });
            bar.set_elapsed("0:00".into());
            let _ = bar.show();
            place_bar(&bar);
        }
        HostEvent::SessionEnded => {
            CONTROLLED_SINCE.set(None);
            let _ = bar.hide();
            // A viewer that gave up while being asked: close the question.
            PENDING_REQUEST.take();
            let _ = request.hide();
        }
        HostEvent::Request(info, reply) => {
            // A newer question replaces an open one (the dropped reply is a no).
            PENDING_REQUEST.set(Some(reply));
            request.set_who(info.who.into());
            request.set_known(info.known.into());
            request.set_verified(info.verified);
            request.set_safety_number(info.safety_number.into());
            request.set_seconds_left(addesk_core::transport::APPROVAL_TIMEOUT.as_secs() as i32);
            let _ = request.show();
            center_window(request.window());
        }
        HostEvent::Failed(why) => {
            home.set_host_state("off".into());
            home.set_host_status(format!("This screen is not shared: {why}").into());
        }
    }
}

/// The bar goes to the top centre of the main screen.
fn place_bar(bar: &ControlledBar) {
    #[cfg(windows)]
    let screen = addesk_capture::primary_screen_size().ok();
    #[cfg(not(windows))]
    let screen = addesk_capture::x11_screen_size(None).ok();
    if let Some((w, _)) = screen {
        let size = bar.window().size();
        let x = (w as i32 - size.width as i32) / 2;
        bar.window().set_position(slint::PhysicalPosition::new(x.max(0), 12));
    }
}

/// Saves what a window drew to `path` (diagnostics).
fn save_window(window: &slint::Window, path: &std::path::Path) {
    match window.take_snapshot() {
        Ok(buf) => {
            let r = image::save_buffer(path, buf.as_bytes(), buf.width(), buf.height(), image::ExtendedColorType::Rgba8);
            println!("app-check: {} {}", path.display(), if r.is_ok() { "saved" } else { "not saved" });
        }
        Err(e) => println!("app-check: {}: {e}", path.display()),
    }
}

/// Diagnostics, off unless `ADDESK_APP_CHECK=<folder>` is set: drives the
/// app through the same callbacks its buttons use and saves what it drew.
/// - After 10 s: `home.png`.
/// - With `ADDESK_APP_CHECK_CONNECT=<id>|<password>`: connects at 12 s,
///   saves `session.png` at 24 s and presses its Disconnect, then saves
///   `home-after.png`.
/// - When someone connects in: `bar.png` after 3 s; with
///   `ADDESK_APP_CHECK_KICK=1`, presses the bar's Disconnect after 5 s.
fn app_check(
    home: &HomeWindow,
    bar: &ControlledBar,
    request: &RequestDialog,
    sessions: &std::rc::Rc<std::cell::RefCell<Vec<(u64, MainWindow)>>>,
) -> Vec<slint::Timer> {
    use std::time::Duration;
    let Some(dir) = std::env::var_os("ADDESK_APP_CHECK").map(std::path::PathBuf::from) else {
        return Vec::new();
    };
    // How long a 1 ms sleep really takes in this process (Windows may coarsen
    // timers for processes with windows): now, and every 5 s on a thread.
    let measure = || {
        let t = std::time::Instant::now();
        for _ in 0..50 {
            std::thread::sleep(Duration::from_millis(1));
        }
        t.elapsed().as_secs_f64() * 1000.0 / 50.0
    };
    println!("app-check: 1 ms sleep takes {:.2} ms (UI thread, start)", measure());
    let _ = std::thread::Builder::new().name("timer-check".into()).spawn(move || {
        for i in 1..=6 {
            std::thread::sleep(Duration::from_secs(5));
            println!("app-check: 1 ms sleep takes {:.2} ms (after {} s)", measure(), i * 5);
        }
    });
    let at = |secs: u64, f: Box<dyn Fn()>| {
        let t = slint::Timer::default();
        t.start(slint::TimerMode::SingleShot, Duration::from_secs(secs), move || f());
        t
    };
    let mut timers = Vec::new();
    let h = home.as_weak();
    let d = dir.clone();
    timers.push(at(10, Box::new(move || {
        if let Some(home) = h.upgrade() {
            save_window(home.window(), &d.join("home.png"));
        }
    })));
    // With `ADDESK_APP_CHECK_BUTTONS=1`: presses Copy and New password at
    // 11 s and saves `home-newpw.png` at 13 s.
    if std::env::var_os("ADDESK_APP_CHECK_BUTTONS").is_some() {
        let h = home.as_weak();
        timers.push(at(11, Box::new(move || {
            if let Some(home) = h.upgrade() {
                println!("app-check: pressing Copy (ID {}) and New password (was {})", home.get_my_id(), home.get_password());
                home.invoke_copy_id();
                home.invoke_new_password();
            }
        })));
        let h = home.as_weak();
        let d = dir.clone();
        timers.push(at(13, Box::new(move || {
            if let Some(home) = h.upgrade() {
                println!("app-check: password now {}", home.get_password());
                save_window(home.window(), &d.join("home-newpw.png"));
            }
        })));
    }
    if let Ok(spec) = std::env::var("ADDESK_APP_CHECK_CONNECT") {
        if let Some((id, pw)) = spec.split_once('|') {
            let (id, pw) = (id.to_string(), pw.to_string());
            let h = home.as_weak();
            timers.push(at(12, Box::new(move || {
                if let Some(home) = h.upgrade() {
                    println!("app-check: connecting to {id}");
                    home.invoke_connect(id.clone().into());
                    let shown = home.get_prompt_id();
                    home.invoke_password_entered(shown, pw.clone().into());
                }
            })));
            let sessions = sessions.clone();
            let d = dir.clone();
            let h = home.as_weak();
            timers.push(at(24, Box::new(move || {
                let first = sessions.borrow().first().map(|(_, w)| w.as_weak());
                if let Some(w) = first.and_then(|w| w.upgrade()) {
                    save_window(w.window(), &d.join("session.png"));
                    println!("app-check: pressing Disconnect in the session");
                    w.invoke_disconnect();
                } else {
                    println!("app-check: no session window");
                }
                let h = h.clone();
                let d = d.clone();
                slint::Timer::single_shot(Duration::from_secs(2), move || {
                    if let Some(home) = h.upgrade() {
                        save_window(home.window(), &d.join("home-after.png"));
                    }
                });
            })));
        }
    }
    // The request dialog: `request.png` after 2 s; with
    // `ADDESK_APP_CHECK_ANSWER=accept` or `decline`, answers it then.
    let r = request.as_weak();
    let d = dir.clone();
    let asked = slint::Timer::default();
    let shown_for = std::rc::Rc::new(std::cell::Cell::new(0u32));
    asked.start(slint::TimerMode::Repeated, Duration::from_secs(1), move || {
        let Some(r) = r.upgrade() else { return };
        shown_for.set(if r.window().is_visible() { shown_for.get() + 1 } else { 0 });
        if shown_for.get() == 2 {
            save_window(r.window(), &d.join("request.png"));
            println!("app-check: asked about `{}` ({})", r.get_who(), r.get_known());
            match std::env::var("ADDESK_APP_CHECK_ANSWER").as_deref() {
                Ok("accept") => {
                    println!("app-check: pressing Accept");
                    r.invoke_accept();
                }
                Ok("decline") => {
                    println!("app-check: pressing Decline");
                    r.invoke_decline();
                }
                _ => {}
            }
        }
    });
    timers.push(asked);
    // The bar: watch for it being shown.
    let b = bar.as_weak();
    let watch = slint::Timer::default();
    let seen = std::rc::Rc::new(std::cell::Cell::new(0u32));
    watch.start(slint::TimerMode::Repeated, Duration::from_secs(1), move || {
        let Some(bar) = b.upgrade() else { return };
        let shown = bar.window().is_visible();
        seen.set(if shown { seen.get() + 1 } else { 0 });
        if seen.get() == 3 {
            save_window(bar.window(), &dir.join("bar.png"));
            println!("app-check: bar shows `{}`", bar.get_who());
        }
        if seen.get() == 5 && std::env::var_os("ADDESK_APP_CHECK_KICK").is_some() {
            println!("app-check: pressing Disconnect in the bar");
            bar.invoke_disconnect();
        }
    });
    timers.push(watch);
    timers
}
