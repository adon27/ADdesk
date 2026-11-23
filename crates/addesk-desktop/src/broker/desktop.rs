//! One remote user's own desktop (phase 6): a headless X server (Xvfb) on a
//! free display, with a cookie of its own, and the user's desktop session
//! running on it through the session helper.
//!
//! Isolation: each display has its own MIT-MAGIC-COOKIE. The user's session
//! gets only its own (in a file it owns, mode 0600); the broker keeps all of
//! them in its own Xauthority file (`XAUTHORITY`, root only) so it can
//! capture and inject. Xvfb listens on no TCP port. Nothing here touches the
//! local user's display.

use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use super::account::Account;

/// Where the broker keeps its runtime files (cookies), root only.
pub const RUN_DIR: &str = "/run/addesk";
/// The broker's own Xauthority file, with every remote display's cookie.
pub fn broker_xauthority() -> PathBuf {
    Path::new(RUN_DIR).join("broker.xauth")
}

/// Remote displays are numbered from here, well above any local ones.
const FIRST_DISPLAY: u32 = 50;
const LAST_DISPLAY: u32 = 199;

pub struct Desktop {
    pub display: u32,
    pub size: (u32, u32),
    cookie: [u8; 16],
    xvfb: Child,
    helper: Child,
    /// The session process's id, which is also its process group.
    session_pid: Option<i32>,
    user_xauth: PathBuf,
}

/// One Xauthority entry for display `n` (family Wild: any host).
fn xauth_entry(n: u32, cookie: &[u8; 16]) -> Vec<u8> {
    let mut e = Vec::new();
    let mut field = |b: &[u8]| {
        e.extend_from_slice(&(b.len() as u16).to_be_bytes());
        e.extend_from_slice(b);
    };
    let family = 0xffffu16.to_be_bytes();
    let mut out = family.to_vec();
    field(b"");
    field(n.to_string().as_bytes());
    field(b"MIT-MAGIC-COOKIE-1");
    field(cookie);
    out.extend_from_slice(&e);
    out
}

fn random_cookie() -> std::io::Result<[u8; 16]> {
    let mut c = [0u8; 16];
    std::fs::File::open("/dev/urandom").and_then(|mut f| std::io::Read::read_exact(&mut f, &mut c))?;
    Ok(c)
}

/// Writes `bytes` to `path` with `mode`, replacing it atomically.
fn write_private(path: &Path, bytes: &[u8], mode: u32) -> std::io::Result<()> {
    let tmp = path.with_extension("tmp");
    let _ = std::fs::remove_file(&tmp);
    let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(mode).open(&tmp)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    std::fs::rename(&tmp, path)
}

/// Rewrites the broker's Xauthority file with these displays' cookies.
fn write_broker_xauthority(entries: &[(u32, [u8; 16])]) -> std::io::Result<()> {
    let mut all = Vec::new();
    for (n, c) in entries {
        all.extend(xauth_entry(*n, c));
    }
    write_private(&broker_xauthority(), &all, 0o600)
}

/// The cookies of the running desktops (for the broker's Xauthority file).
static COOKIES: std::sync::Mutex<Vec<(u32, [u8; 16])>> = std::sync::Mutex::new(Vec::new());

fn display_free(n: u32) -> bool {
    !Path::new(&format!("/tmp/.X{n}-lock")).exists() && !Path::new(&format!("/tmp/.X11-unix/X{n}")).exists()
}

/// Prepares the runtime folder and the broker's Xauthority. Call once, at
/// start, before any thread: it sets `XAUTHORITY` for this process.
pub fn prepare() -> std::io::Result<()> {
    std::fs::create_dir_all(RUN_DIR)?;
    std::fs::set_permissions(RUN_DIR, std::fs::Permissions::from_mode(0o711))?;
    write_broker_xauthority(&[])?;
    // SAFETY: called at start, before any other thread exists.
    unsafe { std::env::set_var("XAUTHORITY", broker_xauthority()) };
    Ok(())
}

impl Desktop {
    /// Starts a display of `size` for `account` and its desktop session
    /// (`session_cmd`, run by the session helper `helper_exe`).
    pub fn start(account: &Account, size: (u32, u32), helper_exe: &Path, session_cmd: &str) -> Result<Self, String> {
        let cookie = random_cookie().map_err(|e| format!("random cookie: {e}"))?;
        let mut last_err = String::from("no free display");
        for n in FIRST_DISPLAY..=LAST_DISPLAY {
            if !display_free(n) {
                continue;
            }
            match Self::start_on(n, cookie, account, size, helper_exe, session_cmd) {
                Ok(d) => return Ok(d),
                Err(e) => {
                    eprintln!("ADdesk broker: display :{n}: {e}");
                    last_err = e;
                }
            }
        }
        Err(last_err)
    }

    fn start_on(
        n: u32,
        cookie: [u8; 16],
        account: &Account,
        size: (u32, u32),
        helper_exe: &Path,
        session_cmd: &str,
    ) -> Result<Self, String> {
        let display = format!(":{n}");
        // The user's own cookie file: theirs, 0600, in the root-only folder
        // (reachable through the 0711 folder by its exact name).
        let user_xauth = Path::new(RUN_DIR).join(format!("xauth-{n}"));
        write_private(&user_xauth, &xauth_entry(n, &cookie), 0o600).map_err(|e| e.to_string())?;
        std::os::unix::fs::chown(&user_xauth, Some(account.uid), Some(account.gid)).map_err(|e| e.to_string())?;

        let geometry = format!("{}x{}x24", size.0, size.1);
        let mut xvfb = Command::new("Xvfb")
            .args([display.as_str(), "-screen", "0", &geometry, "-nolisten", "tcp", "-noreset", "-auth"])
            .arg(&user_xauth)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| format!("cannot start Xvfb (is it installed?): {e}"))?;

        // The broker can reach it once its cookie is in the broker's file.
        {
            let mut all = COOKIES.lock().unwrap();
            all.retain(|(d, _)| *d != n);
            all.push((n, cookie));
            write_broker_xauthority(&all).map_err(|e| e.to_string())?;
        }
        let ready = (|| {
            let until = Instant::now() + Duration::from_secs(10);
            loop {
                if let Ok(Some(status)) = xvfb.try_wait() {
                    return Err(format!("Xvfb exited at once ({status})"));
                }
                if addesk_capture::x11_screen_size(Some(&display)).is_ok() {
                    return Ok(());
                }
                if Instant::now() > until {
                    return Err("Xvfb did not come up within 10 s".to_string());
                }
                std::thread::sleep(Duration::from_millis(100));
            }
        })();
        if let Err(e) = ready {
            let _ = xvfb.kill();
            let _ = xvfb.wait();
            forget_cookie(n);
            let _ = std::fs::remove_file(&user_xauth);
            return Err(e);
        }

        // The session, through the helper (root): PAM session, then the
        // desktop as the user. It prints the desktop's pid on its first line.
        let mut helper = Command::new(helper_exe)
            .args(["session-helper", &account.name, &display])
            .arg(&user_xauth)
            .arg(session_cmd)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .map_err(|e| format!("cannot start the session helper: {e}"))?;
        let session_pid = helper.stdout.take().and_then(|out| {
            let mut line = String::new();
            std::io::BufRead::read_line(&mut std::io::BufReader::new(out), &mut line).ok()?;
            line.trim().strip_prefix("pid ")?.parse::<i32>().ok()
        });
        if session_pid.is_none() {
            let status = helper.wait().map(|s| s.to_string()).unwrap_or_default();
            let _ = xvfb.kill();
            let _ = xvfb.wait();
            forget_cookie(n);
            let _ = std::fs::remove_file(&user_xauth);
            return Err(format!("the desktop session did not start ({status})"));
        }
        Ok(Self { display: n, size, cookie, xvfb, helper, session_pid, user_xauth })
    }

    pub fn display_name(&self) -> String {
        format!(":{}", self.display)
    }

    /// The pid of the desktop session process (its process group).
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn session_pid(&self) -> Option<i32> {
        self.session_pid
    }

    /// The cookie file the user's session uses.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn user_xauthority(&self) -> &Path {
        &self.user_xauth
    }

    /// Still running: the session has not ended (the user did not log out)
    /// and the X server is up.
    pub fn alive(&mut self) -> bool {
        matches!(self.helper.try_wait(), Ok(None)) && matches!(self.xvfb.try_wait(), Ok(None))
    }

    /// Ends the session (its whole process group), the helper (which closes
    /// the PAM session), and the X server; removes the cookie.
    pub fn stop(mut self) {
        if let Some(pid) = self.session_pid.take() {
            unsafe { libc::kill(-pid, libc::SIGTERM) };
        }
        let until = Instant::now() + Duration::from_secs(5);
        while matches!(self.helper.try_wait(), Ok(None)) && Instant::now() < until {
            std::thread::sleep(Duration::from_millis(100));
        }
        if matches!(self.helper.try_wait(), Ok(None)) {
            if let Some(pid) = self.session_pid {
                unsafe { libc::kill(-pid, libc::SIGKILL) };
            }
            let _ = self.helper.kill();
        }
        let _ = self.helper.wait();
        // Without its X server, anything of the session still running loses
        // its display and ends.
        let _ = self.xvfb.kill();
        let _ = self.xvfb.wait();
        forget_cookie(self.display);
        let _ = std::fs::remove_file(&self.user_xauth);
        self.cookie = [0; 16];
    }
}

fn forget_cookie(n: u32) {
    let mut all = COOKIES.lock().unwrap();
    all.retain(|(d, _)| *d != n);
    if let Err(e) = write_broker_xauthority(&all) {
        eprintln!("ADdesk broker: cannot rewrite its Xauthority: {e}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_xauthority_entry_has_the_standard_layout() {
        let e = xauth_entry(52, &[0xab; 16]);
        let mut want = vec![0xff, 0xff, 0, 0, 0, 2, b'5', b'2', 0, 18];
        want.extend_from_slice(b"MIT-MAGIC-COOKIE-1");
        want.extend_from_slice(&[0, 16]);
        want.extend_from_slice(&[0xab; 16]);
        assert_eq!(e, want);
    }

    /// The colour of the pixel at (x, y) on `display`, as 0xRRGGBB.
    fn pixel(display: &str, x: usize, y: usize) -> u32 {
        let mut c = addesk_capture::X11Capturer::new(Some(display)).expect("capture");
        let f = c.grab().expect("grab");
        let i = y * f.stride as usize + x * 4;
        u32::from_be_bytes([0, f.data[i + 2], f.data[i + 1], f.data[i]])
    }

    /// Runs `cmd` with these environment variables; true if it succeeded.
    fn run_ok(cmd: &str, args: &[&str], env: &[(&str, &str)]) -> bool {
        let mut c = Command::new(cmd);
        c.args(args).stdout(Stdio::null()).stderr(Stdio::null());
        for (k, v) in env {
            c.env(k, v);
        }
        c.status().map(|s| s.success()).unwrap_or(false)
    }

    /// Phase 6, the real pieces on a Linux machine, as root: PAM with test
    /// accounts, two own desktops at once, isolation, the local display
    /// untouched, and logout. Needs the setup in docs/linux.md (the PAM
    /// service, the `addesk-remote` group, accounts alice and bob in it and
    /// carol not, each with a `~/.xsession` that paints its own colour) and
    /// `ADDESK_BROKER_TEST=<file with ALICE_PW=, BOB_PW=, CAROL_PW=>`.
    #[test]
    #[ignore = "needs root and the test accounts: ADDESK_BROKER_TEST"]
    fn own_desktops_for_two_accounts_at_once() {
        use super::super::{account, pam};
        let Some(file) = std::env::var_os("ADDESK_BROKER_TEST") else {
            panic!("set ADDESK_BROKER_TEST");
        };
        let text = std::fs::read_to_string(file).unwrap();
        let pw = |k: &str| text.lines().find_map(|l| l.strip_prefix(&format!("{k}="))).unwrap().trim().to_string();

        // PAM and the policy.
        assert!(pam::authenticate("alice", &pw("ALICE_PW"), "test").is_ok(), "alice's right password");
        assert!(pam::authenticate("alice", "not-her-password", "test").is_err(), "a wrong password");
        assert!(pam::authenticate("nobody-such", "x", "test").is_err(), "an unknown account");
        assert!(pam::authenticate("carol", &pw("CAROL_PW"), "test").is_ok(), "carol's password is right...");
        assert!(matches!(account::allowed("carol", "addesk-remote"), Err(account::NotAllowed::NotInGroup(_))), "...but she may not log in remotely");
        let alice = account::allowed("alice", "addesk-remote").expect("alice may");
        let bob = account::allowed("bob", "addesk-remote").expect("bob may");

        // The "local user's" display, with its own picture.
        let local = ":99";
        // Ended however the test ends, so no X server outlives it.
        struct KillOnDrop(Child);
        impl Drop for KillOnDrop {
            fn drop(&mut self) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }
        let _local_x = KillOnDrop(
            Command::new("Xvfb")
                .args([local, "-screen", "0", "640x480x24", "-nolisten", "tcp"])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap(),
        );
        std::thread::sleep(Duration::from_millis(800));
        assert!(run_ok("xsetroot", &["-solid", "#808080"], &[("DISPLAY", local)]));
        let local_before = pixel(local, 300, 300);

        prepare().unwrap();
        // The session helper is the real binary, next to the test's.
        let exe = std::env::current_exe().unwrap();
        let helper = exe
            .ancestors()
            .skip(1)
            .map(|d| d.join("addesk-desktop"))
            .find(|p| p.is_file())
            .expect("build the binary first (cargo build -p addesk-desktop)");
        let a = Desktop::start(&alice, (800, 600), &helper, "\"$HOME/.xsession\"").expect("alice's desktop");
        let b = Desktop::start(&bob, (640, 480), &helper, "\"$HOME/.xsession\"").expect("bob's desktop");
        assert_ne!(a.display, b.display);
        std::thread::sleep(Duration::from_secs(3));

        // Each display shows its own account's desktop.
        assert_eq!(pixel(&a.display_name(), 5, 590), 0x2060c0, "alice's colour on alice's display");
        assert_eq!(pixel(&b.display_name(), 5, 470), 0x20a040, "bob's colour on bob's display");
        // ...and the local one is untouched.
        assert_eq!(pixel(local, 300, 300), local_before, "the local display changed");
        // The sessions run as their users.
        let owner = |pid: i32| {
            let out = Command::new("ps").args(["-o", "user=", "-p", &pid.to_string()]).output().unwrap();
            String::from_utf8_lossy(&out.stdout).trim().to_string()
        };
        assert_eq!(owner(a.session_pid().unwrap()), "alice");
        assert_eq!(owner(b.session_pid().unwrap()), "bob");
        // Isolation: alice's cookie opens her display and not bob's; no cookie opens neither.
        let alice_cookie = a.user_xauthority().to_string_lossy().to_string();
        let try_open = |display: &str, xauth: &str| run_ok("xwininfo", &["-root"], &[("DISPLAY", display), ("XAUTHORITY", xauth)]);
        assert!(try_open(&a.display_name(), &alice_cookie), "alice cannot open her own display");
        assert!(!try_open(&b.display_name(), &alice_cookie), "alice's cookie opens bob's display");
        assert!(!try_open(&b.display_name(), "/nonexistent"), "bob's display is open without a cookie");
        // Her cookie file is hers alone.
        let meta = std::fs::metadata(&alice_cookie).unwrap();
        use std::os::unix::fs::MetadataExt;
        assert_eq!((meta.uid(), meta.mode() & 0o777), (alice.uid, 0o600));

        // Alice logs out (her session ends): her desktop is no longer alive.
        let mut a = a;
        run_ok("pkill", &["-u", "alice", "xterm"], &[]);
        let until = Instant::now() + Duration::from_secs(10);
        while a.alive() && Instant::now() < until {
            std::thread::sleep(Duration::from_millis(200));
        }
        assert!(!a.alive(), "alice logged out but her desktop lives on");
        let (a_display, b_display) = (a.display_name(), b.display_name());
        a.stop();
        b.stop();
        std::thread::sleep(Duration::from_millis(500));
        assert!(!std::path::Path::new(&alice_cookie).exists(), "the cookie file was left behind");
        assert!(addesk_capture::x11_screen_size(Some(&a_display)).is_err(), "alice's X server still runs");
        assert!(addesk_capture::x11_screen_size(Some(&b_display)).is_err(), "bob's X server still runs");
        assert_eq!(pixel(local, 300, 300), local_before, "the local display changed");
    }
}
