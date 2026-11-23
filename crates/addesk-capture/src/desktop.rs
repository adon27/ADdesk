//! Following the input desktop (phase 7, the Windows service).
//!
//! Windows shows the login screen, the lock screen and UAC prompts on other
//! desktops than the user's ("Winlogon" and the secure desktop) in the same
//! session. A thread sees and drives only its own desktop, so the capture
//! and input threads of the service's helper move to whichever desktop
//! receives input. Only SYSTEM may open those desktops; for anyone else the
//! attempt fails and the thread stays where it is.

use std::sync::atomic::{AtomicBool, Ordering};

use windows::Win32::Foundation::HANDLE;
use windows::Win32::System::StationsAndDesktops::{
    CloseDesktop, GetThreadDesktop, GetUserObjectInformationW, OpenInputDesktop, SetThreadDesktop, DESKTOP_ACCESS_FLAGS,
    DESKTOP_CONTROL_FLAGS, HDESK, UOI_NAME,
};
use windows::Win32::System::Threading::GetCurrentThreadId;

static FOLLOW: AtomicBool = AtomicBool::new(false);

/// Turns following on for this process (the service's helper). Capture then
/// attaches to the input desktop each time it opens.
pub fn set_follow_input_desktop(on: bool) {
    FOLLOW.store(on, Ordering::SeqCst);
}

pub fn follows_input_desktop() -> bool {
    FOLLOW.load(Ordering::SeqCst)
}

/// GENERIC_ALL for desktops: read, create windows, journal, enumerate,
/// switch, write.
const DESKTOP_ALL: DESKTOP_ACCESS_FLAGS = DESKTOP_ACCESS_FLAGS(0x1000_0000);

fn name_of(desk: HDESK) -> Option<String> {
    let mut buf = [0u16; 128];
    let mut needed = 0u32;
    let ok = unsafe {
        GetUserObjectInformationW(
            HANDLE(desk.0),
            UOI_NAME,
            Some(buf.as_mut_ptr().cast()),
            (buf.len() * 2) as u32,
            Some(&mut needed),
        )
    };
    ok.ok()?;
    let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    Some(String::from_utf16_lossy(&buf[..len]))
}

/// The name of the desktop that receives input now ("Default", "Winlogon",
/// ...), if this process may look.
pub fn input_desktop_name() -> Option<String> {
    let desk = unsafe { OpenInputDesktop(DESKTOP_CONTROL_FLAGS(0), false, DESKTOP_ACCESS_FLAGS(0x0001)) }.ok()?; // DESKTOP_READOBJECTS
    let name = name_of(desk);
    let _ = unsafe { CloseDesktop(desk) };
    name
}

/// The name of this thread's desktop.
pub fn thread_desktop_name() -> Option<String> {
    let desk = unsafe { GetThreadDesktop(GetCurrentThreadId()) }.ok()?;
    name_of(desk) // not closed: GetThreadDesktop's handle is not ours
}

/// Moves this thread to the input desktop, if it is not on it already.
/// Returns the input desktop's name. The thread must own no windows.
pub fn attach_to_input_desktop() -> Result<String, String> {
    let desk = unsafe { OpenInputDesktop(DESKTOP_CONTROL_FLAGS(0), false, DESKTOP_ALL) }
        .map_err(|e| format!("cannot open the input desktop: {e}"))?;
    let name = name_of(desk).unwrap_or_default();
    if thread_desktop_name().as_deref() == Some(name.as_str()) {
        let _ = unsafe { CloseDesktop(desk) };
        return Ok(name);
    }
    match unsafe { SetThreadDesktop(desk) } {
        // The handle stays open while the thread uses the desktop. One leaks
        // per switch, which happens only on a log-in, lock or UAC prompt.
        Ok(()) => Ok(name),
        Err(e) => {
            let _ = unsafe { CloseDesktop(desk) };
            Err(format!("cannot move to the {name} desktop: {e}"))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_user_process_sees_its_own_desktop() {
        // As an ordinary user the thread is on "Default".
        assert_eq!(thread_desktop_name().as_deref(), Some("Default"));
    }
}
