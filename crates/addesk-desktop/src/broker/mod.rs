//! The session broker (phase 6): `addesk-desktop broker`, run as root on Linux.
//!
//! It is reachable by its own ADdesk ID and takes several viewers at once.
//! Each viewer logs in to a real account on this machine (PAM) and gets that
//! account's own desktop, on a headless X server of its own, while whoever
//! sits at the machine keeps theirs. Design: docs/phase-6-tasks.md.
//!
//! - One desktop per account. A dropped viewer can come back to it; a new
//!   login to an account whose desktop has a viewer takes it over.
//! - A desktop ends when its user logs out, or after `--linger` with no viewer.
//! - Policy: the account must be in `--group` (default `addesk-remote`); root
//!   never. Wrong logins are limited like passwords. Every attempt and every
//!   session start and end goes to the audit log.

pub mod account;
pub mod desktop;
pub mod pam;

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use addesk_core::proto::ControlMessage;
use addesk_core::transport::{HostHandles, LoginHandler, LoginRequest, SessionPipeline};
use tokio::sync::{mpsc, oneshot};

use account::Audit;
use desktop::Desktop;

/// The broker's settings, from its command line.
#[derive(Debug, Clone)]
pub struct Settings {
    pub group: String,
    pub size: (u32, u32),
    pub linger: Duration,
    pub session: Option<String>,
    pub audit_log: PathBuf,
}

impl Settings {
    fn parse(args: &[String]) -> Result<Self, String> {
        let mut s = Settings {
            group: "addesk-remote".into(),
            size: (1920, 1080),
            linger: Duration::from_secs(600),
            session: None,
            audit_log: "/var/log/addesk-broker.log".into(),
        };
        let mut it = args.iter();
        while let Some(a) = it.next() {
            let mut value = || it.next().cloned().ok_or_else(|| format!("{a} needs a value"));
            match a.as_str() {
                "--group" => s.group = value()?,
                "--size" => {
                    let v = value()?;
                    let (w, h) = v.split_once('x').ok_or("--size is WIDTHxHEIGHT, for example 1920x1080")?;
                    let (w, h): (u32, u32) = (w.parse().map_err(|_| "bad --size")?, h.parse().map_err(|_| "bad --size")?);
                    if !(320..=7680).contains(&w) || !(240..=4320).contains(&h) || w % 2 != 0 || h % 2 != 0 {
                        return Err("--size: even numbers from 320x240 to 7680x4320".into());
                    }
                    s.size = (w, h);
                }
                "--linger" => s.linger = Duration::from_secs(value()?.parse().map_err(|_| "--linger is in seconds")?),
                "--session" => s.session = Some(value()?),
                "--audit-log" => s.audit_log = value()?.into(),
                other => return Err(format!("unknown broker option {other}")),
            }
        }
        Ok(s)
    }
}

/// An account's desktop and who is watching it.
struct Entry {
    desktop: Desktop,
    /// The current viewer: its attachment number and how to end it.
    viewer: Option<(u64, oneshot::Sender<()>)>,
    /// When the last viewer left (for `linger`).
    detached_since: Option<Instant>,
}

type Desktops = Arc<Mutex<HashMap<String, Entry>>>;

/// The session command for `account`: `--session`, else `~/.xsession`, else
/// the first desktop found.
fn session_command(settings: &Settings, account: &account::Account) -> String {
    if let Some(cmd) = &settings.session {
        return cmd.clone();
    }
    let xsession = std::path::Path::new(&account.home).join(".xsession");
    if let Ok(meta) = std::fs::metadata(&xsession) {
        use std::os::unix::fs::PermissionsExt;
        if meta.is_file() && meta.permissions().mode() & 0o111 != 0 {
            return shell_quote(&xsession.to_string_lossy());
        }
    }
    const DESKTOPS: &[&str] = &[
        "startxfce4",
        "startlxqt",
        "mate-session",
        "startlxde",
        "openbox-session",
        "startplasma-x11",
        "gnome-session",
        "xterm",
    ];
    let path = std::env::var("PATH").unwrap_or_else(|_| "/usr/local/bin:/usr/bin:/bin".into());
    for d in DESKTOPS {
        if path.split(':').any(|dir| std::path::Path::new(dir).join(d).is_file()) {
            return d.to_string();
        }
    }
    "xterm".into()
}

fn shell_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

/// The viewer as the audit log names it: ID and the start of its key.
fn viewer_name(req: &LoginRequest) -> (String, String) {
    let key: String = req.viewer_key[..8].iter().map(|b| format!("{b:02x}")).collect();
    (req.viewer_id.clone().unwrap_or_else(|| "-".into()), key)
}

/// A fresh capture-encode pipeline and injector on `display`, for one viewer.
/// `kick` ends it: the viewer is told goodbye and its video stops.
fn attach(display: &str, size: (u32, u32), kick: oneshot::Receiver<()>) -> Result<SessionPipeline, String> {
    use addesk_capture::resilient::ResilientCapture;
    let (enc_tx, mut enc_rx) = mpsc::channel::<Vec<u8>>(4);
    let (video_tx, video_rx) = mpsc::channel::<Vec<u8>>(4);
    let (force_key_tx, force_key_rx) = mpsc::unbounded_channel::<()>();
    let (ctrl_tx, ctrl_rx) = mpsc::unbounded_channel::<ControlMessage>();
    let (estimate_tx, estimate_rx) = tokio::sync::watch::channel(0u32);
    let capture = ResilientCapture::new(addesk_capture::X11Source { display: Some(display.to_string()) });
    let stats_tx = ctrl_tx.clone();
    let name = display.to_string();
    std::thread::Builder::new()
        .name(format!("capture{display}"))
        .spawn(move || {
            if let Err(e) = crate::capture_encode_loop(capture, size, enc_tx, force_key_rx, stats_tx, estimate_rx) {
                eprintln!("ADdesk broker: capture of {name} stopped: {e}");
            }
        })
        .map_err(|e| e.to_string())?;
    // Between the encoder and the transport, so the broker can end this
    // viewer (a takeover, a logout) without ending the desktop.
    tokio::spawn(async move {
        let mut kick = kick;
        loop {
            tokio::select! {
                _ = &mut kick => {
                    let _ = ctrl_tx.send(ControlMessage::Bye);
                    tokio::time::sleep(Duration::from_millis(300)).await;
                    return; // drops video_tx: the transport ends the session
                }
                frame = enc_rx.recv() => match frame {
                    Some(f) => {
                        if video_tx.send(f).await.is_err() {
                            return; // the viewer's session ended
                        }
                    }
                    None => return,
                },
            }
        }
    });
    let input_tx = spawn_injector(display)?;
    Ok(SessionPipeline { video_rx, force_keyframe_tx: force_key_tx, input_tx, estimate_tx, control_out_rx: ctrl_rx, screen_size: size })
}

fn spawn_injector(display: &str) -> Result<mpsc::UnboundedSender<addesk_core::proto::InputEvent>, String> {
    let (tx, mut rx) = mpsc::unbounded_channel::<addesk_core::proto::InputEvent>();
    let mut injector = addesk_input::X11Injector::new(Some(display)).map_err(|e| e.to_string())?;
    std::thread::Builder::new()
        .name(format!("inject{display}"))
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

/// Checks a login and attaches the viewer to the account's desktop, starting
/// one if needed. Blocking (PAM, Xvfb): run it off the async threads.
/// `attached` learns which desktop this viewer got.
fn handle_login(
    req: LoginRequest,
    settings: &Settings,
    desktops: &Desktops,
    audit: &Audit,
    helper_exe: &std::path::Path,
    attached: &Mutex<Option<(String, u64)>>,
) -> Option<SessionPipeline> {
    static NEXT_ATTACH: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    let (viewer, key) = viewer_name(&req);
    let user = req.user.clone();
    let fields = |extra: &[(&'static str, String)]| -> Vec<(&'static str, String)> {
        let mut f = vec![("account", user.clone()), ("viewer", viewer.clone()), ("key", key.clone())];
        f.extend(extra.iter().cloned());
        f
    };
    let log = |event: &str, f: Vec<(&'static str, String)>| {
        let pairs: Vec<(&str, &str)> = f.iter().map(|(k, v)| (*k, v.as_str())).collect();
        audit.log(event, &pairs);
    };
    // The password first, then the policy, so a refusal takes the same time
    // (PAM's delay) whether or not the account exists or is allowed.
    let checked = pam::authenticate(&req.user, &req.password, &format!("addesk:{viewer}"));
    drop(req);
    if let Err(e) = checked {
        log("login-refused", fields(&[("why", e)]));
        return None;
    }
    let account = match account::allowed(&user, &settings.group) {
        Ok(a) => a,
        Err(why) => {
            log("login-refused", fields(&[("why", why.to_string())]));
            return None;
        }
    };
    log("login-ok", fields(&[]));

    let mut map = desktops.lock().unwrap();
    // A desktop that ended meanwhile (logged out) is replaced.
    if map.get_mut(&user).is_some_and(|e| !e.desktop.alive()) {
        let old = map.remove(&user).unwrap();
        log("desktop-ended", fields(&[("display", old.desktop.display_name()), ("why", "the session ended".into())]));
        std::thread::spawn(move || old.desktop.stop());
    }
    if !map.contains_key(&user) {
        let cmd = session_command(settings, &account);
        match Desktop::start(&account, settings.size, helper_exe, &cmd) {
            Ok(d) => {
                log("desktop-started", fields(&[("display", d.display_name()), ("session", cmd)]));
                map.insert(user.clone(), Entry { desktop: d, viewer: None, detached_since: None });
            }
            Err(e) => {
                log("desktop-failed", fields(&[("why", e)]));
                return None;
            }
        }
    }
    let entry = map.get_mut(&user).expect("just made sure");
    if let Some((_, kick)) = entry.viewer.take() {
        log("viewer-replaced", fields(&[("display", entry.desktop.display_name())]));
        let _ = kick.send(());
    }
    let (kick_tx, kick_rx) = oneshot::channel();
    let display = entry.desktop.display_name();
    let size = entry.desktop.size;
    match attach(&display, size, kick_rx) {
        Ok(p) => {
            let n = NEXT_ATTACH.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            entry.viewer = Some((n, kick_tx));
            entry.detached_since = None;
            *attached.lock().unwrap() = Some((user.clone(), n));
            log("viewer-attached", fields(&[("display", display)]));
            Some(p)
        }
        Err(e) => {
            log("attach-failed", fields(&[("display", display), ("why", e)]));
            entry.detached_since.get_or_insert_with(Instant::now);
            None
        }
    }
}

/// `addesk-desktop broker [options]`.
pub fn run(args: Vec<String>) -> Result<(), Box<dyn std::error::Error>> {
    let settings = Settings::parse(&args)?;
    if unsafe { libc::geteuid() } != 0 {
        return Err("the broker must run as root (it starts other accounts' sessions); see docs/linux.md".into());
    }
    // Its own device identity and ID, apart from any user's.
    if std::env::var_os("ADDESK_IDENTITY_DIR").is_none() {
        // SAFETY: before any thread starts.
        unsafe { std::env::set_var("ADDESK_IDENTITY_DIR", "/var/lib/addesk") };
    }
    desktop::prepare()?;
    // The helper is this same program. Inside an AppImage that is the copy
    // the AppImage runs (mounted or extracted), which exists while the broker
    // runs; the helper inherits the library path the AppImage set up.
    let helper_exe: PathBuf = std::env::current_exe()?;
    let audit = Arc::new(Audit::new(&settings.audit_log));
    let ip = crate::local_ipv4();
    let identity = crate::connect::identity()?;
    let desktops: Desktops = Arc::new(Mutex::new(HashMap::new()));

    // Wrong logins count against the same limits as wrong passwords.
    let (auth_tx, mut auth_rx) = mpsc::unbounded_channel();
    let auth = addesk_core::auth::HostAuth {
        events: Some(auth_tx),
        // No connection password: logins only. A random one, never shown.
        ..addesk_core::auth::HostAuth::new(addesk_core::identity::connection_password()?)
    };
    {
        let audit = audit.clone();
        std::thread::spawn(move || {
            while let Some(e) = auth_rx.blocking_recv() {
                if let addesk_core::auth::AuthEvent::Refused { retry_after } = e {
                    audit.log("login-rate-limited", &[("retry_after_s", &retry_after.as_secs().to_string())]);
                }
            }
        });
    }

    let rt = tokio::runtime::Runtime::new()?;
    rt.block_on(async move {
        // A service keeps trying: at boot the network (or DNS) may not be up yet.
        let server = crate::connect::server_url()?;
        let mut wait = Duration::from_secs(2);
        let (id, mut signaling) = loop {
            let attempt = async {
                let id = crate::connect::register(&identity).await?;
                let s = addesk_core::signal::worker::HostSignaling::connect_multi(&server, identity.clone(), id.clone())
                    .await
                    .map_err(|e| crate::connect::explain(&e, &server))?;
                Ok::<_, String>((id, s))
            };
            match attempt.await {
                Ok(r) => break r,
                Err(e) => {
                    eprintln!("ADdesk broker: {e}; trying again in {} s", wait.as_secs());
                    tokio::time::sleep(wait).await;
                    wait = (wait * 2).min(Duration::from_secs(60));
                }
            }
        };
        println!("ADdesk broker: online via {server}");
        println!("ADdesk broker: ADdesk ID:            {}", id.grouped());
        println!(
            "ADdesk broker: accounts in the group {} can log in for their own desktop ({}x{})",
            settings.group, settings.size.0, settings.size.1
        );
        println!("ADdesk broker: on another PC run:  addesk-desktop view {} --login <account>", id.grouped());
        if account::group_id(&settings.group).is_none() {
            println!(
                "ADdesk broker: WARNING: the group {} does not exist, so nobody can log in. Create it: groupadd {}",
                settings.group, settings.group
            );
        }
        audit.log("broker-started", &[("id", id.as_str()), ("group", &settings.group)]);

        // Housekeeping: logged-out desktops, and ones without a viewer too long.
        {
            let desktops = desktops.clone();
            let audit = audit.clone();
            let linger = settings.linger;
            tokio::spawn(async move {
                let mut tick = tokio::time::interval(Duration::from_secs(2));
                loop {
                    tick.tick().await;
                    let mut ended = Vec::new();
                    {
                        let mut map = desktops.lock().unwrap();
                        let users: Vec<String> = map.keys().cloned().collect();
                        for user in users {
                            let e = map.get_mut(&user).unwrap();
                            let why = if !e.desktop.alive() {
                                Some("the user logged out".to_string())
                            } else if e.viewer.is_none() && e.detached_since.is_some_and(|t| t.elapsed() >= linger) {
                                Some(format!("no viewer for {} s", linger.as_secs()))
                            } else {
                                None
                            };
                            if let Some(why) = why {
                                let mut e = map.remove(&user).unwrap();
                                if let Some((_, kick)) = e.viewer.take() {
                                    let _ = kick.send(());
                                }
                                audit.log("desktop-ended", &[("account", &user), ("display", &e.desktop.display_name()), ("why", &why)]);
                                ended.push(e.desktop);
                            }
                        }
                    }
                    for d in ended {
                        tokio::task::spawn_blocking(move || d.stop());
                    }
                }
            });
        }

        let helper_exe = Arc::new(helper_exe);
        let settings = Arc::new(settings);
        loop {
            let Some(mut link) = signaling.next_session().await else {
                return Err::<(), String>("the ADdesk server no longer accepts this broker".into());
            };
            link.policy = crate::connect::policy();
            let attached: Arc<Mutex<Option<(String, u64)>>> = Arc::new(Mutex::new(None));
            let handler: LoginHandler = {
                let (settings, desktops, audit, helper_exe, attached) =
                    (settings.clone(), desktops.clone(), audit.clone(), helper_exe.clone(), attached.clone());
                Arc::new(move |req: LoginRequest| {
                    let (tx, rx) = oneshot::channel();
                    let (settings, desktops, audit, helper_exe, attached) =
                        (settings.clone(), desktops.clone(), audit.clone(), helper_exe.clone(), attached.clone());
                    tokio::task::spawn_blocking(move || {
                        let _ = tx.send(handle_login(req, &settings, &desktops, &audit, &helper_exe, &attached));
                    });
                    rx
                })
            };
            let mut handles = HostHandles {
                // Placeholders until a login brings the account's pipeline.
                video_rx: mpsc::channel(1).1,
                force_keyframe_tx: mpsc::unbounded_channel().0,
                input_tx: mpsc::unbounded_channel().0,
                control_out_rx: mpsc::unbounded_channel().1,
                control_in_tx: mpsc::unbounded_channel().0,
                estimate_tx: tokio::sync::watch::channel(0).0,
                max_bitrate_bps: crate::bitrate::PROBE_CEILING,
                auth: auth.clone(),
                identity: identity.clone(),
                peer_check: addesk_core::auth::accept_any_peer(),
                approval: None,
                login: Some(handler),
            };
            let desktops = desktops.clone();
            let audit = audit.clone();
            let size = settings.size;
            tokio::spawn(async move {
                let result = addesk_core::transport::run_host_session(link, ip, size, &mut handles).await;
                // Drops the pipeline's ends: its capture and injector stop.
                drop(handles);
                let Some((user, n)) = attached.lock().unwrap().take() else {
                    if let Err(e) = result {
                        eprintln!("ADdesk broker: a viewer left without a session: {e}");
                    }
                    return;
                };
                let mut map = desktops.lock().unwrap();
                if let Some(e) = map.get_mut(&user) {
                    // Only if it is still this viewer's (not taken over).
                    if e.viewer.as_ref().is_some_and(|(m, _)| *m == n) {
                        e.viewer = None;
                        e.detached_since = Some(Instant::now());
                        let why = match &result {
                            Ok(()) => "ended".to_string(),
                            Err(e) => e.to_string(),
                        };
                        audit.log("viewer-detached", &[("account", &user), ("display", &e.desktop.display_name()), ("why", &why)]);
                    }
                }
            });
        }
    })?;
    Ok(())
}

/// `addesk-desktop session-helper USER DISPLAY XAUTHORITY COMMAND`, run by
/// the broker as root: opens the PAM session, runs the desktop as the user,
/// waits for it, and closes the session. Prints `pid N` (the desktop's
/// process, also its process group) on its first line.
pub fn session_helper(args: Vec<String>) -> Result<(), Box<dyn std::error::Error>> {
    use std::os::unix::process::CommandExt;
    let [user, display, xauth, cmd] = args.as_slice() else {
        return Err("usage: addesk-desktop session-helper USER DISPLAY XAUTHORITY COMMAND (run by the broker)".into());
    };
    if unsafe { libc::geteuid() } != 0 {
        return Err("the session helper runs as root, started by the broker".into());
    }
    let account = account::lookup(user).ok_or("no such account")?;
    if account.uid == 0 {
        return Err("refusing a root session".into());
    }
    let session = pam::Session::open(user, display)?;

    let mut env: Vec<(String, String)> = vec![
        ("HOME".into(), account.home.clone()),
        ("USER".into(), account.name.clone()),
        ("LOGNAME".into(), account.name.clone()),
        ("SHELL".into(), if account.shell.is_empty() { "/bin/sh".into() } else { account.shell.clone() }),
        ("PATH".into(), "/usr/local/bin:/usr/bin:/bin:/usr/local/games:/usr/games".into()),
        ("DISPLAY".into(), display.clone()),
        ("XAUTHORITY".into(), xauth.clone()),
        ("XDG_SESSION_TYPE".into(), "x11".into()),
        ("XDG_SESSION_CLASS".into(), "user".into()),
        ("LANG".into(), std::env::var("LANG").unwrap_or_else(|_| "C.UTF-8".into())),
    ];
    for (k, v) in session.env() {
        env.retain(|(have, _)| *have != k);
        env.push((k, v));
    }
    // Under its own D-Bus session bus where that exists, as display managers do.
    let have_dbus_run = ["/usr/bin/dbus-run-session", "/bin/dbus-run-session"].iter().any(|p| std::path::Path::new(p).exists());
    let script = if have_dbus_run { format!("exec dbus-run-session -- {cmd}") } else { format!("exec {cmd}") };

    let name_c = std::ffi::CString::new(account.name.as_str())?;
    let (uid, gid) = (account.uid, account.gid);
    let mut command = std::process::Command::new("/bin/sh");
    command
        .arg("-c")
        .arg(&script)
        .env_clear()
        .envs(env.iter().map(|(k, v)| (k.as_str(), v.as_str())))
        .current_dir(if std::path::Path::new(&account.home).is_dir() { account.home.as_str() } else { "/" })
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    // SAFETY: only async-signal-safe calls between fork and exec.
    unsafe {
        command.pre_exec(move || {
            // Its own process group (and session), so the broker can end
            // everything it starts; then drop to the user, groups first.
            if libc::setsid() < 0
                || libc::initgroups(name_c.as_ptr(), gid as libc::gid_t) != 0
                || libc::setgid(gid) != 0
                || libc::setuid(uid) != 0
            {
                return Err(std::io::Error::last_os_error());
            }
            // Never able to regain root.
            if libc::setuid(0) == 0 {
                return Err(std::io::Error::other("could still become root"));
            }
            Ok(())
        });
    }
    let mut child = match command.spawn() {
        Ok(c) => c,
        Err(e) => {
            session.close();
            return Err(format!("cannot start the desktop session: {e}").into());
        }
    };
    {
        use std::io::Write;
        let mut out = std::io::stdout().lock();
        writeln!(out, "pid {}", child.id())?;
        out.flush()?;
    }
    let status = child.wait();
    session.close();
    let status = status?;
    if !status.success() {
        return Err(format!("the desktop session ended: {status}").into());
    }
    Ok(())
}
