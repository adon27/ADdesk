//! PAM (Linux-PAM), called directly: checking an account's password, and
//! opening and closing the login session its desktop runs in (phase 6).
//!
//! The PAM service is `addesk` (`/etc/pam.d/addesk`, installed with the
//! broker; see `packaging/linux/pam.d-addesk`).

use std::ffi::{CStr, CString, c_char, c_int, c_void};

/// The PAM service name.
pub const SERVICE: &str = "addesk";

const PAM_SUCCESS: c_int = 0;
const PAM_BUF_ERR: c_int = 5;
const PAM_CONV_ERR: c_int = 19;

const PAM_PROMPT_ECHO_OFF: c_int = 1;
const PAM_PROMPT_ECHO_ON: c_int = 2;

const PAM_SILENT: c_int = 0x8000;
const PAM_DISALLOW_NULL_AUTHTOK: c_int = 0x0001;
const PAM_ESTABLISH_CRED: c_int = 0x0002;
const PAM_DELETE_CRED: c_int = 0x0004;

const PAM_TTY: c_int = 3;
const PAM_RHOST: c_int = 4;
const PAM_XDISPLAY: c_int = 11;

#[repr(C)]
struct PamMessage {
    msg_style: c_int,
    msg: *const c_char,
}

#[repr(C)]
struct PamResponse {
    resp: *mut c_char,
    resp_retcode: c_int,
}

type ConvFn = extern "C" fn(c_int, *mut *const PamMessage, *mut *mut PamResponse, *mut c_void) -> c_int;

#[repr(C)]
struct PamConv {
    conv: ConvFn,
    appdata_ptr: *mut c_void,
}

#[link(name = "pam")]
unsafe extern "C" {
    fn pam_start(service: *const c_char, user: *const c_char, conv: *const PamConv, pamh: *mut *mut c_void) -> c_int;
    fn pam_end(pamh: *mut c_void, status: c_int) -> c_int;
    fn pam_authenticate(pamh: *mut c_void, flags: c_int) -> c_int;
    fn pam_acct_mgmt(pamh: *mut c_void, flags: c_int) -> c_int;
    fn pam_setcred(pamh: *mut c_void, flags: c_int) -> c_int;
    fn pam_open_session(pamh: *mut c_void, flags: c_int) -> c_int;
    fn pam_close_session(pamh: *mut c_void, flags: c_int) -> c_int;
    fn pam_set_item(pamh: *mut c_void, item_type: c_int, item: *const c_void) -> c_int;
    fn pam_putenv(pamh: *mut c_void, name_value: *const c_char) -> c_int;
    fn pam_getenvlist(pamh: *mut c_void) -> *mut *mut c_char;
    fn pam_strerror(pamh: *mut c_void, errnum: c_int) -> *const c_char;
}

/// What the conversation answers with. Wiped when dropped.
struct Creds {
    user: CString,
    password: CString,
}

impl Drop for Creds {
    fn drop(&mut self) {
        // CString has no zeroize; overwrite its bytes in place.
        let bytes = self.password.as_ptr() as *mut u8;
        let len = self.password.as_bytes().len();
        for i in 0..len {
            unsafe { std::ptr::write_volatile(bytes.add(i), 0) };
        }
    }
}

/// The conversation: the password for hidden prompts, the account name for
/// visible ones, nothing for messages. Linux-PAM passes an array of pointers.
extern "C" fn converse(n: c_int, msgs: *mut *const PamMessage, resp: *mut *mut PamResponse, data: *mut c_void) -> c_int {
    if n <= 0 || n > 32 || msgs.is_null() || resp.is_null() || data.is_null() {
        return PAM_CONV_ERR;
    }
    let creds = unsafe { &*(data as *const Creds) };
    let out = unsafe { libc::calloc(n as usize, std::mem::size_of::<PamResponse>()) } as *mut PamResponse;
    if out.is_null() {
        return PAM_BUF_ERR;
    }
    for i in 0..n as usize {
        let msg = unsafe { *msgs.add(i) };
        if msg.is_null() {
            continue;
        }
        let answer = match unsafe { (*msg).msg_style } {
            PAM_PROMPT_ECHO_OFF => Some(&creds.password),
            PAM_PROMPT_ECHO_ON => Some(&creds.user),
            _ => None, // PAM_ERROR_MSG, PAM_TEXT_INFO
        };
        if let Some(s) = answer {
            // PAM frees these with free().
            let copy = unsafe { libc::strdup(s.as_ptr()) };
            if copy.is_null() {
                unsafe { libc::free(out as *mut c_void) };
                return PAM_BUF_ERR;
            }
            unsafe { (*out.add(i)).resp = copy };
        }
    }
    unsafe { *resp = out };
    PAM_SUCCESS
}

/// An open PAM handle with its conversation data.
struct Handle {
    h: *mut c_void,
    // Kept alive for the conversation (it points into this box).
    _creds: Box<Creds>,
    _conv: Box<PamConv>,
    last: c_int,
}

// The handle is only ever used from one thread at a time.
unsafe impl Send for Handle {}

impl Handle {
    fn start(user: &str, password: &str) -> Result<Self, String> {
        let user_c = CString::new(user).map_err(|_| "bad account name".to_string())?;
        let creds = Box::new(Creds {
            user: user_c.clone(),
            password: CString::new(password).map_err(|_| "bad password".to_string())?,
        });
        let conv = Box::new(PamConv { conv: converse, appdata_ptr: &*creds as *const Creds as *mut c_void });
        let service = CString::new(SERVICE).unwrap();
        let mut h: *mut c_void = std::ptr::null_mut();
        let rc = unsafe { pam_start(service.as_ptr(), user_c.as_ptr(), &*conv, &mut h) };
        if rc != PAM_SUCCESS || h.is_null() {
            return Err(format!("pam_start failed ({rc})"));
        }
        Ok(Self { h, _creds: creds, _conv: conv, last: PAM_SUCCESS })
    }

    fn check(&mut self, what: &str, rc: c_int) -> Result<(), String> {
        self.last = rc;
        if rc == PAM_SUCCESS {
            return Ok(());
        }
        let text = unsafe { pam_strerror(self.h, rc) };
        let text = if text.is_null() { String::new() } else { unsafe { CStr::from_ptr(text) }.to_string_lossy().into_owned() };
        Err(format!("{what}: {text} ({rc})"))
    }

    fn set_item(&mut self, item: c_int, value: &str) -> Result<(), String> {
        let v = CString::new(value).map_err(|_| "bad PAM item".to_string())?;
        let rc = unsafe { pam_set_item(self.h, item, v.as_ptr() as *const c_void) };
        self.check("pam_set_item", rc)
    }

    fn putenv(&mut self, name_value: &str) -> Result<(), String> {
        let v = CString::new(name_value).map_err(|_| "bad PAM env".to_string())?;
        let rc = unsafe { pam_putenv(self.h, v.as_ptr()) };
        self.check("pam_putenv", rc)
    }

    fn env(&self) -> Vec<(String, String)> {
        let list = unsafe { pam_getenvlist(self.h) };
        let mut out = Vec::new();
        if list.is_null() {
            return out;
        }
        let mut i = 0;
        loop {
            let p = unsafe { *list.add(i) };
            if p.is_null() {
                break;
            }
            let s = unsafe { CStr::from_ptr(p) }.to_string_lossy().into_owned();
            if let Some((k, v)) = s.split_once('=') {
                out.push((k.to_string(), v.to_string()));
            }
            unsafe { libc::free(p as *mut c_void) };
            i += 1;
        }
        unsafe { libc::free(list as *mut c_void) };
        out
    }
}

impl Drop for Handle {
    fn drop(&mut self) {
        unsafe { pam_end(self.h, self.last) };
    }
}

/// Checks `user`'s password and that the account may log in now (not
/// expired or locked). `rhost` names where the attempt came from, for the
/// system's own logs.
pub fn authenticate(user: &str, password: &str, rhost: &str) -> Result<(), String> {
    let mut h = Handle::start(user, password)?;
    h.set_item(PAM_RHOST, rhost)?;
    let rc = unsafe { pam_authenticate(h.h, PAM_SILENT | PAM_DISALLOW_NULL_AUTHTOK) };
    h.check("authentication", rc)?;
    // An expired password (PAM_NEW_AUTHTOK_REQD) is a refusal too: there is
    // no way to change it from here.
    let rc = unsafe { pam_acct_mgmt(h.h, PAM_SILENT | PAM_DISALLOW_NULL_AUTHTOK) };
    h.check("account", rc)?;
    Ok(())
}

/// An open login session (the session helper holds it while the desktop runs).
pub struct Session {
    h: Handle,
    creds_set: bool,
}

impl Session {
    /// Opens the session for `user` on X display `display` (":50"): the
    /// account check, credentials, `pam_open_session` (which, with
    /// `pam_systemd`, registers a logind session for this process and its
    /// children). The password was checked already, by the broker.
    pub fn open(user: &str, display: &str) -> Result<Self, String> {
        let mut h = Handle::start(user, "")?;
        h.set_item(PAM_TTY, display)?;
        h.set_item(PAM_XDISPLAY, display)?;
        h.putenv("XDG_SESSION_TYPE=x11")?;
        h.putenv("XDG_SESSION_CLASS=user")?;
        let rc = unsafe { pam_acct_mgmt(h.h, PAM_SILENT) };
        h.check("account", rc)?;
        let rc = unsafe { pam_setcred(h.h, PAM_ESTABLISH_CRED | PAM_SILENT) };
        h.check("credentials", rc)?;
        let mut s = Self { h, creds_set: true };
        let rc = unsafe { pam_open_session(s.h.h, PAM_SILENT) };
        s.h.check("session", rc)?;
        Ok(s)
    }

    /// The environment PAM modules set for the session (XDG_RUNTIME_DIR, ...).
    pub fn env(&self) -> Vec<(String, String)> {
        self.h.env()
    }

    pub fn close(mut self) {
        unsafe { pam_close_session(self.h.h, PAM_SILENT) };
        if std::mem::take(&mut self.creds_set) {
            unsafe { pam_setcred(self.h.h, PAM_DELETE_CRED | PAM_SILENT) };
        }
    }
}
