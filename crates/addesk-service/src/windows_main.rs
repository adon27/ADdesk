//! The Windows side of addesk-service: commands, the service entry point, and
//! the supervision of the host helper.

use std::ffi::OsString;
use std::io::{BufRead, Write};
use std::os::windows::io::FromRawHandle;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use windows::core::{PCWSTR, PWSTR, s, w};
use windows::Win32::Foundation::{
    CloseHandle, LocalFree, SetHandleInformation, BOOL, HANDLE, HANDLE_FLAGS, HANDLE_FLAG_INHERIT, HLOCAL,
    WAIT_OBJECT_0,
};
use windows::Win32::Security::Cryptography::{
    BCryptGenRandom, CryptProtectData, CryptUnprotectData, BCRYPT_USE_SYSTEM_PREFERRED_RNG, CRYPT_INTEGER_BLOB,
};
use windows::Win32::Security::{
    DuplicateTokenEx, SecurityImpersonation, SetTokenInformation, TokenPrimary, TokenSessionId, SECURITY_ATTRIBUTES,
    TOKEN_ACCESS_MASK,
};
use windows::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};
use windows::Win32::System::Pipes::CreatePipe;
use windows::Win32::System::RemoteDesktop::WTSGetActiveConsoleSessionId;
use windows::Win32::System::Threading::{
    CreateProcessAsUserW, GetCurrentProcess, GetExitCodeProcess, OpenProcessToken, TerminateProcess,
    WaitForSingleObject, CREATE_NO_WINDOW, PROCESS_INFORMATION, STARTF_USESTDHANDLES, STARTUPINFOW,
};
use windows_service::service::{
    ServiceAccess, ServiceAction, ServiceActionType, ServiceControl, ServiceControlAccept, ServiceErrorControl,
    ServiceExitCode, ServiceFailureActions, ServiceFailureResetPeriod, ServiceInfo, ServiceStartType, ServiceState,
    ServiceStatus, ServiceType,
};
use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};

pub const SERVICE_NAME: &str = "ADdeskService";
const DISPLAY_NAME: &str = "ADdesk";
const DESCRIPTION: &str = "Keeps ADdesk reachable with nobody at the PC, including the login screen and UAC prompts.";
/// The permanent password must hold up to guessing for as long as it is used.
const MIN_PASSWORD: usize = 10;
const HELPER_EXE: &str = "addesk-desktop.exe";

/// `%ProgramData%\ADdesk\service`: the service's device key, its password and
/// its log. Readable by SYSTEM and Administrators only.
pub fn data_dir() -> PathBuf {
    let base = std::env::var_os("ProgramData").map(PathBuf::from).unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"));
    base.join("ADdesk").join("service")
}

pub fn run(args: Vec<String>) -> Result<(), String> {
    match args.first().map(String::as_str) {
        Some("run") => run_service(),
        Some("console") => console(&args[1..]),
        Some("install") => install(),
        Some("uninstall") => uninstall(),
        Some("set-password") => set_password_command(),
        Some("status") => status(),
        _ => Err(concat!(
            "usage: addesk-service install | uninstall | set-password | status   (as administrator)\n",
            "       addesk-service console [--data-dir DIR]   (test the supervision without installing;\n",
            "                                                    the password comes from ADDESK_SERVICE_PASSWORD)"
        )
        .into()),
    }
}

// ---------------------------------------------------------------------------
// The password, sealed with DPAPI (machine scope) in the data folder.
// ---------------------------------------------------------------------------

fn password_file(dir: &Path) -> PathBuf {
    dir.join("password.bin")
}

fn dpapi(data: &[u8], protect: bool) -> Result<Vec<u8>, String> {
    let input = CRYPT_INTEGER_BLOB { cbData: data.len() as u32, pbData: data.as_ptr() as *mut u8 };
    let mut out = CRYPT_INTEGER_BLOB::default();
    // CRYPTPROTECT_UI_FORBIDDEN (1) | CRYPTPROTECT_LOCAL_MACHINE (4)
    let flags = 0x1 | 0x4;
    let r = unsafe {
        if protect {
            CryptProtectData(&input, PCWSTR::null(), None, None, None, flags, &mut out)
        } else {
            CryptUnprotectData(&input, None, None, None, None, flags, &mut out)
        }
    };
    r.map_err(|e| format!("DPAPI: {e}"))?;
    let bytes = unsafe { std::slice::from_raw_parts(out.pbData, out.cbData as usize) }.to_vec();
    unsafe {
        std::ptr::write_bytes(out.pbData, 0, out.cbData as usize);
        let _ = LocalFree(HLOCAL(out.pbData.cast()));
    }
    Ok(bytes)
}

pub fn save_password(dir: &Path, password: &str) -> Result<(), String> {
    let sealed = dpapi(password.as_bytes(), true)?;
    let tmp = password_file(dir).with_extension("tmp");
    std::fs::write(&tmp, sealed).map_err(|e| format!("cannot write the password: {e}"))?;
    std::fs::rename(&tmp, password_file(dir)).map_err(|e| format!("cannot write the password: {e}"))
}

pub fn load_password(dir: &Path) -> Result<String, String> {
    let sealed = std::fs::read(password_file(dir)).map_err(|_| "no password is set; run: addesk-service set-password".to_string())?;
    let bytes = dpapi(&sealed, false)?;
    String::from_utf8(bytes).map_err(|_| "the stored password is damaged; set it again".into())
}

fn random_token() -> Result<String, String> {
    let mut b = [0u8; 24];
    unsafe { BCryptGenRandom(None, &mut b, BCRYPT_USE_SYSTEM_PREFERRED_RNG) }
        .ok()
        .map_err(|e| format!("random: {e}"))?;
    Ok(b.iter().map(|x| format!("{x:02x}")).collect())
}

// ---------------------------------------------------------------------------
// Log file (rotated at 4 MB).
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct Log {
    path: PathBuf,
    echo: bool,
    lock: Arc<Mutex<()>>,
}

impl Log {
    fn new(path: PathBuf, echo: bool) -> Self {
        Self { path, echo, lock: Arc::new(Mutex::new(())) }
    }

    fn line(&self, text: &str) {
        let _g = self.lock.lock().unwrap();
        let secs = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
        let line = format!("[{secs}] {text}");
        if self.echo {
            println!("{line}");
        }
        if std::fs::metadata(&self.path).map(|m| m.len() > 4 << 20).unwrap_or(false) {
            let _ = std::fs::rename(&self.path, self.path.with_extension("log.old"));
        }
        if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(&self.path) {
            let _ = writeln!(f, "{line}");
        }
    }
}

// ---------------------------------------------------------------------------
// Ctrl+Alt+Del: SendSAS from sas.dll, which Windows accepts from a service.
// ---------------------------------------------------------------------------

fn send_sas() -> Result<(), String> {
    let lib = unsafe { LoadLibraryW(w!("sas.dll")) }.map_err(|e| format!("sas.dll: {e}"))?;
    let f = unsafe { GetProcAddress(lib, s!("SendSAS")) }.ok_or("sas.dll has no SendSAS")?;
    let send: extern "system" fn(BOOL) = unsafe { std::mem::transmute(f) };
    // FALSE: called from a service (not as the user).
    send(BOOL(0));
    Ok(())
}

/// What a line from the helper asks for.
#[derive(Debug, PartialEq, Eq)]
enum HelperLine<'a> {
    SecureAttention,
    Log(&'a str),
}

/// The helper asks for Ctrl+Alt+Del with exactly `ADDESK-SAS <token>`; any
/// other line (including one with a wrong token) is only logged.
fn parse_helper_line<'a>(line: &'a str, token: &str) -> HelperLine<'a> {
    match line.trim_end().strip_prefix("ADDESK-SAS ") {
        Some(t) if t == token => HelperLine::SecureAttention,
        _ => HelperLine::Log(line),
    }
}

// ---------------------------------------------------------------------------
// The helper process.
// ---------------------------------------------------------------------------

enum Proc {
    /// Console mode: an ordinary child.
    Child(std::process::Child),
    /// Service mode: started as SYSTEM in a session.
    Raw { process: HANDLE, pid: u32 },
}

// The process handle is only used from the supervision thread.
unsafe impl Send for Proc {}

impl Proc {
    fn pid(&self) -> u32 {
        match self {
            Proc::Child(c) => c.id(),
            Proc::Raw { pid, .. } => *pid,
        }
    }

    /// Its exit code once it has exited.
    fn exited(&mut self) -> Option<u32> {
        match self {
            Proc::Child(c) => c.try_wait().ok().flatten().map(|s| s.code().unwrap_or(-1) as u32),
            Proc::Raw { process, .. } => {
                if unsafe { WaitForSingleObject(*process, 0) } != WAIT_OBJECT_0 {
                    return None;
                }
                let mut code = 0u32;
                let _ = unsafe { GetExitCodeProcess(*process, &mut code) };
                Some(code)
            }
        }
    }

    fn kill(&mut self) {
        match self {
            Proc::Child(c) => {
                let _ = c.kill();
                let _ = c.wait();
            }
            Proc::Raw { process, .. } => unsafe {
                let _ = TerminateProcess(*process, 1);
                let _ = WaitForSingleObject(*process, 5000);
            },
        }
    }
}

impl Drop for Proc {
    fn drop(&mut self) {
        if let Proc::Raw { process, .. } = self {
            let _ = unsafe { CloseHandle(*process) };
        }
    }
}

fn helper_exe() -> Result<PathBuf, String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let helper = exe.with_file_name(HELPER_EXE);
    if helper.is_file() {
        Ok(helper)
    } else {
        Err(format!("{} is missing next to {}", HELPER_EXE, exe.display()))
    }
}

/// Starts the helper. `session`: as SYSTEM in that session (the service);
/// `None`: as this user, here (console mode). Returns the process, the pipe
/// to its stdin and the pipe from its stdout and stderr.
fn spawn_helper(session: Option<u32>) -> Result<(Proc, std::fs::File, std::fs::File), String> {
    let exe = helper_exe()?;
    let Some(session) = session else {
        // Console mode: both outputs into one pipe, as for the service.
        let (r, w) = make_pipe(false)?;
        let w2 = w.try_clone().map_err(|e| e.to_string())?;
        let mut child = std::process::Command::new(&exe)
            .args(["host", "--service"])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::from(w))
            .stderr(std::process::Stdio::from(w2))
            .spawn()
            .map_err(|e| format!("cannot start {}: {e}", exe.display()))?;
        let stdin = child.stdin.take().expect("piped");
        return Ok((Proc::Child(child), file_from_child_stdin(stdin), r));
    };
    unsafe {
        // This process's token (SYSTEM), as a primary token for that session.
        let mut own = HANDLE::default();
        OpenProcessToken(GetCurrentProcess(), TOKEN_ACCESS_MASK(0x02000000), &mut own).map_err(|e| format!("token: {e}"))?;
        let mut token = HANDLE::default();
        let dup = DuplicateTokenEx(own, TOKEN_ACCESS_MASK(0x02000000), None, SecurityImpersonation, TokenPrimary, &mut token);
        let _ = CloseHandle(own);
        dup.map_err(|e| format!("token: {e}"))?;
        let set = SetTokenInformation(token, TokenSessionId, (&session as *const u32).cast(), 4);
        if let Err(e) = set {
            let _ = CloseHandle(token);
            return Err(format!("token session: {e}"));
        }

        // Pipes: the child's ends are inheritable, ours are not.
        let sa = SECURITY_ATTRIBUTES { nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32, lpSecurityDescriptor: std::ptr::null_mut(), bInheritHandle: BOOL(1) };
        let (mut in_r, mut in_w, mut out_r, mut out_w) = (HANDLE::default(), HANDLE::default(), HANDLE::default(), HANDLE::default());
        CreatePipe(&mut in_r, &mut in_w, Some(&sa), 0).map_err(|e| format!("pipe: {e}"))?;
        CreatePipe(&mut out_r, &mut out_w, Some(&sa), 0).map_err(|e| format!("pipe: {e}"))?;
        let _ = SetHandleInformation(in_w, HANDLE_FLAG_INHERIT.0, HANDLE_FLAGS(0));
        let _ = SetHandleInformation(out_r, HANDLE_FLAG_INHERIT.0, HANDLE_FLAGS(0));

        let mut desktop: Vec<u16> = "winsta0\\default\0".encode_utf16().collect();
        let mut cmdline: Vec<u16> = format!("\"{}\" host --service\0", exe.display()).encode_utf16().collect();
        let si = STARTUPINFOW {
            cb: std::mem::size_of::<STARTUPINFOW>() as u32,
            lpDesktop: PWSTR(desktop.as_mut_ptr()),
            dwFlags: STARTF_USESTDHANDLES,
            hStdInput: in_r,
            hStdOutput: out_w,
            hStdError: out_w,
            ..Default::default()
        };
        let mut pi = PROCESS_INFORMATION::default();
        let created = CreateProcessAsUserW(
            token,
            PCWSTR::null(),
            PWSTR(cmdline.as_mut_ptr()),
            None,
            None,
            true,
            CREATE_NO_WINDOW,
            None,
            PCWSTR::null(),
            &si,
            &mut pi,
        );
        let _ = CloseHandle(token);
        let _ = CloseHandle(in_r);
        let _ = CloseHandle(out_w);
        if let Err(e) = created {
            let _ = CloseHandle(in_w);
            let _ = CloseHandle(out_r);
            return Err(format!("cannot start the helper in session {session}: {e}"));
        }
        let _ = CloseHandle(pi.hThread);
        let stdin = std::fs::File::from_raw_handle(in_w.0 as _);
        let stdout = std::fs::File::from_raw_handle(out_r.0 as _);
        Ok((Proc::Raw { process: pi.hProcess, pid: pi.dwProcessId }, stdin, stdout))
    }
}

fn file_from_child_stdin(stdin: std::process::ChildStdin) -> std::fs::File {
    use std::os::windows::io::{FromRawHandle, IntoRawHandle};
    unsafe { std::fs::File::from_raw_handle(stdin.into_raw_handle()) }
}

/// An anonymous pipe as two files (read end, write end).
fn make_pipe(inheritable: bool) -> Result<(std::fs::File, std::fs::File), String> {
    let sa = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: std::ptr::null_mut(),
        bInheritHandle: BOOL(inheritable as i32),
    };
    let (mut r, mut w) = (HANDLE::default(), HANDLE::default());
    unsafe { CreatePipe(&mut r, &mut w, Some(&sa), 0) }.map_err(|e| format!("pipe: {e}"))?;
    unsafe { Ok((std::fs::File::from_raw_handle(r.0 as _), std::fs::File::from_raw_handle(w.0 as _))) }
}

// ---------------------------------------------------------------------------
// Supervision: one helper in the active console session, always.
// ---------------------------------------------------------------------------

struct Supervisor {
    /// Run the helper as SYSTEM in the console session (the service), or as
    /// this user here (console mode).
    as_system: bool,
    password: String,
    log: Log,
}

fn active_console_session() -> Option<u32> {
    let s = unsafe { WTSGetActiveConsoleSessionId() };
    (s != 0xFFFF_FFFF).then_some(s)
}

impl Supervisor {
    fn run(&self, stop: &AtomicBool) {
        let mut helper: Option<(Proc, Option<u32>, Instant)> = None;
        let mut backoff = Duration::from_secs(1);
        let mut next_start = Instant::now();
        while !stop.load(Ordering::SeqCst) {
            // Where the helper should run: the console session (it changes on
            // log-in, log-out and user switch). Console mode: here.
            let want = if self.as_system { active_console_session() } else { Some(0) };

            if let Some((proc, session, started)) = helper.as_mut() {
                let moved = *session != want;
                if let Some(code) = proc.exited() {
                    let ran = started.elapsed();
                    self.log.line(&format!("helper {} exited with {code} after {} s", proc.pid(), ran.as_secs()));
                    backoff = if ran < Duration::from_secs(10) { (backoff * 2).min(Duration::from_secs(30)) } else { Duration::from_secs(1) };
                    next_start = Instant::now() + backoff;
                    helper = None;
                } else if moved {
                    self.log.line(&format!("console session is now {want:?}; moving the helper"));
                    proc.kill();
                    helper = None;
                    next_start = Instant::now();
                }
            }

            if helper.is_none() && want.is_some() && Instant::now() >= next_start {
                match self.start(want.filter(|_| self.as_system)) {
                    Ok(proc) => {
                        self.log.line(&format!("helper {} started in session {:?}", proc.pid(), want));
                        helper = Some((proc, want, Instant::now()));
                    }
                    Err(e) => {
                        self.log.line(&format!("helper start failed: {e}"));
                        backoff = (backoff * 2).min(Duration::from_secs(30));
                        next_start = Instant::now() + backoff;
                    }
                }
            }
            std::thread::sleep(Duration::from_millis(500));
        }
        if let Some((mut proc, _, _)) = helper.take() {
            self.log.line("stopping the helper");
            proc.kill();
        }
    }

    fn start(&self, session: Option<u32>) -> Result<Proc, String> {
        let token = random_token()?;
        let (proc, mut stdin, stdout) = spawn_helper(session)?;
        // The password and the token, then close: nothing else goes in.
        writeln!(stdin, "{}\n{}", self.password, token).map_err(|e| format!("helper stdin: {e}"))?;
        drop(stdin);
        let log = self.log.clone();
        let as_system = self.as_system;
        std::thread::spawn(move || {
            for line in std::io::BufReader::new(stdout).lines() {
                let Ok(line) = line else { break };
                match parse_helper_line(&line, &token) {
                    HelperLine::SecureAttention if as_system => match send_sas() {
                        Ok(()) => log.line("Ctrl+Alt+Del sent (asked by the viewer)"),
                        Err(e) => log.line(&format!("Ctrl+Alt+Del failed: {e}")),
                    },
                    HelperLine::SecureAttention => log.line("Ctrl+Alt+Del asked for (console mode: not sent)"),
                    HelperLine::Log(text) => log.line(&format!("helper: {text}")),
                }
            }
        });
        Ok(proc)
    }
}

// ---------------------------------------------------------------------------
// The service entry point.
// ---------------------------------------------------------------------------

windows_service::define_windows_service!(ffi_service_main, service_main);

fn run_service() -> Result<(), String> {
    windows_service::service_dispatcher::start(SERVICE_NAME, ffi_service_main)
        .map_err(|e| format!("not started by the service manager ({e}); use `install`, or `console` for a test"))
}

fn service_main(_args: Vec<OsString>) {
    let dir = data_dir();
    let log = Log::new(dir.join("service.log"), false);
    if let Err(e) = service_body(&dir, &log) {
        log.line(&format!("service stopped: {e}"));
    }
}

fn service_body(dir: &Path, log: &Log) -> Result<(), String> {
    let stop = Arc::new(AtomicBool::new(false));
    let s = stop.clone();
    let handler = move |control| match control {
        ServiceControl::Stop | ServiceControl::Shutdown => {
            s.store(true, Ordering::SeqCst);
            ServiceControlHandlerResult::NoError
        }
        ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
        _ => ServiceControlHandlerResult::NotImplemented,
    };
    let status = service_control_handler::register(SERVICE_NAME, handler).map_err(|e| e.to_string())?;
    let report = |state: ServiceState, accept: ServiceControlAccept| {
        let _ = status.set_service_status(ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: state,
            controls_accepted: accept,
            exit_code: ServiceExitCode::Win32(0),
            checkpoint: 0,
            wait_hint: Duration::from_secs(10),
            process_id: None,
        });
    };
    report(ServiceState::Running, ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN);
    log.line("service started");
    let result = (|| {
        // The helper finds its identity here (it inherits this variable).
        // SAFETY: before any thread of ours starts.
        unsafe { std::env::set_var("ADDESK_IDENTITY_DIR", dir) };
        let password = load_password(dir)?;
        Supervisor { as_system: true, password, log: log.clone() }.run(&stop);
        Ok::<(), String>(())
    })();
    log.line("service stopping");
    report(ServiceState::Stopped, ServiceControlAccept::empty());
    result
}

// ---------------------------------------------------------------------------
// Commands.
// ---------------------------------------------------------------------------

/// `console`: the supervision as this user, for tests. The helper cannot
/// reach the login screen or UAC prompts this way, and Ctrl+Alt+Del is only
/// logged.
fn console(args: &[String]) -> Result<(), String> {
    let dir = match args.iter().position(|a| a == "--data-dir") {
        Some(i) => PathBuf::from(args.get(i + 1).ok_or("--data-dir needs a folder")?),
        None => {
            let base = std::env::var_os("LOCALAPPDATA").map(PathBuf::from).ok_or("LOCALAPPDATA is not set")?;
            base.join("ADdesk").join("service-console")
        }
    };
    std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let password = match std::env::var("ADDESK_SERVICE_PASSWORD") {
        Ok(p) if p.chars().count() >= MIN_PASSWORD => {
            save_password(&dir, &p)?;
            p
        }
        Ok(_) => return Err(format!("ADDESK_SERVICE_PASSWORD: use at least {MIN_PASSWORD} characters")),
        Err(_) => load_password(&dir)?,
    };
    // SAFETY: before any thread starts.
    unsafe { std::env::set_var("ADDESK_IDENTITY_DIR", &dir) };
    let log = Log::new(dir.join("service.log"), true);
    log.line(&format!("console mode; data in {}", dir.display()));
    let stop = AtomicBool::new(false);
    Supervisor { as_system: false, password, log }.run(&stop);
    Ok(())
}

fn ask_password() -> Result<String, String> {
    let p = rpassword::prompt_password(format!("Permanent password for this PC (at least {MIN_PASSWORD} characters): "))
        .map_err(|e| e.to_string())?;
    if p.chars().count() < MIN_PASSWORD {
        return Err(format!("too short: use at least {MIN_PASSWORD} characters"));
    }
    let again = rpassword::prompt_password("The same again: ").map_err(|e| e.to_string())?;
    if again != p {
        return Err("the two did not match".into());
    }
    Ok(p)
}

fn run_quiet(cmd: &str, args: &[&str]) -> Result<String, String> {
    let out = std::process::Command::new(cmd).args(args).output().map_err(|e| format!("{cmd}: {e}"))?;
    let text = String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr);
    if out.status.success() { Ok(text) } else { Err(format!("{cmd} {}: {}", args.join(" "), text.trim())) }
}

const SAS_KEY: &str = r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System";

fn manager(access: ServiceManagerAccess) -> Result<ServiceManager, String> {
    ServiceManager::local_computer(None::<&str>, access)
        .map_err(|e| format!("cannot open the service manager ({e}); run this as administrator"))
}

fn install() -> Result<(), String> {
    let mgr = manager(ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE)?;
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    helper_exe()?;
    let dir = data_dir();
    std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    // SYSTEM and Administrators only (by SID, so it works in every language).
    run_quiet(
        "icacls",
        &[&dir.to_string_lossy(), "/inheritance:r", "/grant:r", "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F"],
    )?;
    if load_password(&dir).is_err() {
        save_password(&dir, &ask_password()?)?;
    }
    // Ctrl+Alt+Del from a service needs this policy; remember what was there.
    let before = dir.join("sas-policy-before.txt");
    if !before.exists() {
        let old = run_quiet("reg", &["query", SAS_KEY, "/v", "SoftwareSASGeneration"])
            .ok()
            .and_then(|t| t.split_whitespace().last().map(str::to_string))
            .unwrap_or_else(|| "absent".into());
        std::fs::write(&before, &old).map_err(|e| e.to_string())?;
    }
    run_quiet("reg", &["add", SAS_KEY, "/v", "SoftwareSASGeneration", "/t", "REG_DWORD", "/d", "1", "/f"])?;

    let info = ServiceInfo {
        name: SERVICE_NAME.into(),
        display_name: DISPLAY_NAME.into(),
        service_type: ServiceType::OWN_PROCESS,
        start_type: ServiceStartType::AutoStart,
        error_control: ServiceErrorControl::Normal,
        executable_path: exe,
        launch_arguments: vec!["run".into()],
        dependencies: vec![],
        account_name: None, // LocalSystem
        account_password: None,
    };
    let service = mgr
        .create_service(&info, ServiceAccess::CHANGE_CONFIG | ServiceAccess::START | ServiceAccess::QUERY_STATUS)
        .map_err(|e| format!("cannot create the service ({e}); is it installed already?"))?;
    let _ = service.set_description(DESCRIPTION);
    let restart = ServiceAction { action_type: ServiceActionType::Restart, delay: Duration::from_secs(5) };
    let _ = service.update_failure_actions(ServiceFailureActions {
        reset_period: ServiceFailureResetPeriod::After(Duration::from_secs(3600)),
        reboot_msg: None,
        command: None,
        actions: Some(vec![restart.clone(), restart.clone(), restart]),
    });
    service.start::<&str>(&[]).map_err(|e| format!("installed, but it did not start: {e}"))?;
    println!("ADdesk service installed and started.");
    println!("Its ADdesk ID appears in {} within a few seconds (addesk-service status).", dir.join("service.log").display());
    Ok(())
}

fn stop_and_wait(service: &windows_service::service::Service) {
    if let Ok(s) = service.query_status() {
        if s.current_state != ServiceState::Stopped {
            let _ = service.stop();
            let until = Instant::now() + Duration::from_secs(15);
            while Instant::now() < until {
                match service.query_status() {
                    Ok(s) if s.current_state == ServiceState::Stopped => break,
                    _ => std::thread::sleep(Duration::from_millis(300)),
                }
            }
        }
    }
}

fn uninstall() -> Result<(), String> {
    let mgr = manager(ServiceManagerAccess::CONNECT)?;
    let service = mgr
        .open_service(SERVICE_NAME, ServiceAccess::STOP | ServiceAccess::DELETE | ServiceAccess::QUERY_STATUS)
        .map_err(|e| format!("the service is not installed, or this is not an administrator ({e})"))?;
    stop_and_wait(&service);
    service.delete().map_err(|e| format!("cannot remove the service: {e}"))?;
    let dir = data_dir();
    let before = dir.join("sas-policy-before.txt");
    if let Ok(old) = std::fs::read_to_string(&before) {
        let old = old.trim();
        let restored = if old == "absent" {
            run_quiet("reg", &["delete", SAS_KEY, "/v", "SoftwareSASGeneration", "/f"]).map(|_| ())
        } else {
            let value = u32::from_str_radix(old.trim_start_matches("0x"), 16).unwrap_or(0).to_string();
            run_quiet("reg", &["add", SAS_KEY, "/v", "SoftwareSASGeneration", "/t", "REG_DWORD", "/d", &value, "/f"]).map(|_| ())
        };
        match restored {
            Ok(()) => {
                let _ = std::fs::remove_file(&before);
            }
            Err(e) => eprintln!("could not restore the Ctrl+Alt+Del policy: {e}"),
        }
    }
    let _ = std::fs::remove_file(password_file(&dir));
    println!("ADdesk service removed. Its device key stays in {} (same ID if installed again).", dir.display());
    Ok(())
}

fn set_password_command() -> Result<(), String> {
    let mgr = manager(ServiceManagerAccess::CONNECT)?;
    let dir = data_dir();
    if !dir.exists() {
        return Err("the service is not installed".into());
    }
    save_password(&dir, &ask_password()?).map_err(|e| format!("{e} (run this as administrator)"))?;
    // The running helper holds the old one: restart the service.
    if let Ok(service) = mgr.open_service(SERVICE_NAME, ServiceAccess::STOP | ServiceAccess::START | ServiceAccess::QUERY_STATUS) {
        stop_and_wait(&service);
        service.start::<&str>(&[]).map_err(|e| format!("password saved, but the service did not start again: {e}"))?;
    }
    println!("Password changed.");
    Ok(())
}

fn status() -> Result<(), String> {
    let mgr = manager(ServiceManagerAccess::CONNECT)?;
    match mgr.open_service(SERVICE_NAME, ServiceAccess::QUERY_STATUS) {
        Ok(s) => {
            let st = s.query_status().map_err(|e| e.to_string())?;
            println!("service: {:?}", st.current_state);
        }
        Err(_) => println!("service: not installed"),
    }
    let log = std::fs::read_to_string(data_dir().join("service.log")).unwrap_or_default();
    if let Some(line) = log.lines().rev().find(|l| l.contains("ADdesk ID:")) {
        println!("{}", line.split("helper: ").last().unwrap_or(line).trim());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_exact_token_asks_for_ctrl_alt_del() {
        let t = "0123456789abcdef0123456789abcdef";
        assert_eq!(parse_helper_line(&format!("ADDESK-SAS {t}"), t), HelperLine::SecureAttention);
        assert_eq!(parse_helper_line(&format!("ADDESK-SAS {t}\r"), t), HelperLine::SecureAttention);
        for line in ["ADDESK-SAS wrong", "ADDESK-SAS ", "ADDESK-SAS", "x ADDESK-SAS 0123", "ADdesk host: waiting"] {
            assert!(matches!(parse_helper_line(line, t), HelperLine::Log(_)), "{line}");
        }
        assert!(matches!(parse_helper_line(&format!("ADDESK-SAS {t}x"), t), HelperLine::Log(_)));
    }

    #[test]
    fn the_password_round_trips_through_dpapi() {
        let dir = std::env::temp_dir().join(format!("addesk-service-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        save_password(&dir, "a long permanent password").unwrap();
        let raw = std::fs::read(password_file(&dir)).unwrap();
        assert!(!raw.windows(6).any(|w| w == b"perman"), "the password is stored in the clear");
        assert_eq!(load_password(&dir).unwrap(), "a long permanent password");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn tokens_are_random_and_long() {
        let (a, b) = (random_token().unwrap(), random_token().unwrap());
        assert_eq!(a.len(), 48);
        assert_ne!(a, b);
    }
}
