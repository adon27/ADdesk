//! Accounts, the remote-login policy, and the audit log (phase 6).

use std::ffi::{CStr, CString};
use std::io::Write;

/// A local account, from the password database.
#[derive(Debug, Clone)]
pub struct Account {
    pub name: String,
    pub uid: u32,
    pub gid: u32,
    pub home: String,
    pub shell: String,
}

/// Looks up `name` (getpwnam_r).
pub fn lookup(name: &str) -> Option<Account> {
    let cname = CString::new(name).ok()?;
    let mut pw: libc::passwd = unsafe { std::mem::zeroed() };
    let mut buf = vec![0 as libc::c_char; 16 * 1024];
    let mut result: *mut libc::passwd = std::ptr::null_mut();
    let rc = unsafe { libc::getpwnam_r(cname.as_ptr(), &mut pw, buf.as_mut_ptr(), buf.len(), &mut result) };
    if rc != 0 || result.is_null() {
        return None;
    }
    let s = |p: *const libc::c_char| if p.is_null() { String::new() } else { unsafe { CStr::from_ptr(p) }.to_string_lossy().into_owned() };
    Some(Account { name: s(pw.pw_name), uid: pw.pw_uid, gid: pw.pw_gid, home: s(pw.pw_dir), shell: s(pw.pw_shell) })
}

/// The account's groups (getgrouplist), primary group included.
pub fn groups(account: &Account) -> Vec<u32> {
    let Ok(name) = CString::new(account.name.as_str()) else { return Vec::new() };
    let mut n: libc::c_int = 64;
    loop {
        let mut list = vec![0 as libc::gid_t; n as usize];
        let mut count = n;
        let rc = unsafe { libc::getgrouplist(name.as_ptr(), account.gid, list.as_mut_ptr(), &mut count) };
        if rc >= 0 {
            list.truncate(count.max(0) as usize);
            return list;
        }
        if count <= n || n > 65536 {
            return Vec::new();
        }
        n = count;
    }
}

/// The id of group `name`, if it exists.
pub fn group_id(name: &str) -> Option<u32> {
    let cname = CString::new(name).ok()?;
    let mut gr: libc::group = unsafe { std::mem::zeroed() };
    let mut buf = vec![0 as libc::c_char; 64 * 1024];
    let mut result: *mut libc::group = std::ptr::null_mut();
    let rc = unsafe { libc::getgrnam_r(cname.as_ptr(), &mut gr, buf.as_mut_ptr(), buf.len(), &mut result) };
    (rc == 0 && !result.is_null()).then_some(gr.gr_gid)
}

/// Why an account may not be reached remotely (for the audit log only; the
/// viewer is told nothing more than "refused").
#[derive(Debug, PartialEq, Eq)]
pub enum NotAllowed {
    NoSuchAccount,
    Root,
    NotInGroup(String),
    NoSuchGroup(String),
}

impl std::fmt::Display for NotAllowed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            NotAllowed::NoSuchAccount => write!(f, "no such account"),
            NotAllowed::Root => write!(f, "root may never log in remotely"),
            NotAllowed::NotInGroup(g) => write!(f, "not in the group {g}"),
            NotAllowed::NoSuchGroup(g) => write!(f, "the group {g} does not exist, so no account may log in"),
        }
    }
}

/// ADdesk's policy: the account exists, is not root, and is in `group`.
pub fn allowed(name: &str, group: &str) -> Result<Account, NotAllowed> {
    let account = lookup(name).ok_or(NotAllowed::NoSuchAccount)?;
    if account.uid == 0 {
        return Err(NotAllowed::Root);
    }
    let gid = group_id(group).ok_or_else(|| NotAllowed::NoSuchGroup(group.to_string()))?;
    if !groups(&account).contains(&gid) {
        return Err(NotAllowed::NotInGroup(group.to_string()));
    }
    Ok(account)
}

/// The audit log: one line per event, appended, also on stderr.
pub struct Audit {
    path: std::path::PathBuf,
}

impl Audit {
    pub fn new(path: impl Into<std::path::PathBuf>) -> Self {
        Self { path: path.into() }
    }

    /// `event` with its fields, `key=value`; values are quoted when needed so
    /// that a crafted account name cannot forge a line.
    pub fn log(&self, event: &str, fields: &[(&str, &str)]) {
        let mut line = format!("{} {event}", utc_now());
        for (k, v) in fields {
            line.push(' ');
            line.push_str(k);
            line.push('=');
            line.push_str(&quote(v));
        }
        eprintln!("ADdesk broker: {line}");
        let file = std::fs::OpenOptions::new().create(true).append(true).open(&self.path);
        match file {
            Ok(mut f) => {
                let _ = writeln!(f, "{line}");
            }
            Err(e) => eprintln!("ADdesk broker: cannot write the audit log {}: {e}", self.path.display()),
        }
    }
}

/// `v` as is when it is plain, else in quotes with escapes (no newlines).
fn quote(v: &str) -> String {
    let plain = !v.is_empty() && v.chars().all(|c| c.is_ascii_alphanumeric() || "._-:/@".contains(c));
    if plain {
        return v.to_string();
    }
    let mut s = String::from("\"");
    for c in v.chars() {
        match c {
            '"' => s.push_str("\\\""),
            '\\' => s.push_str("\\\\"),
            c if c.is_control() => s.push_str(&format!("\\u{{{:x}}}", c as u32)),
            c => s.push(c),
        }
    }
    s.push('"');
    s
}

/// The time now, UTC, as `2026-11-23T08:15:02Z`.
fn utc_now() -> String {
    let secs = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0) as i64;
    let (days, rem) = (secs.div_euclid(86_400), secs.rem_euclid(86_400));
    // Civil date from days since 1970-01-01 (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!("{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z", rem / 3600, rem % 3600 / 60, rem % 60)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn root_and_unknown_accounts_are_never_allowed() {
        assert_eq!(allowed("root", "root").err(), Some(NotAllowed::Root));
        assert_eq!(allowed("no-such-user-addesk-test", "root").err(), Some(NotAllowed::NoSuchAccount));
    }

    #[test]
    fn audit_values_cannot_forge_a_line() {
        assert_eq!(quote("alice"), "alice");
        assert_eq!(quote("a b"), "\"a b\"");
        assert_eq!(quote("x\nevent=forged"), "\"x\\u{a}event=forged\"");
        assert_eq!(quote(""), "\"\"");
    }

    #[test]
    fn the_time_is_utc_in_iso_form() {
        let t = utc_now();
        assert_eq!(t.len(), 20, "{t}");
        assert!(t.starts_with("20") && t.ends_with('Z'), "{t}");
    }
}
