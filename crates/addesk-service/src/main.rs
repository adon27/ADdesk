//! The ADdesk Windows service (phase 7). See docs/phase-7-tasks.md.
//!
//! `addesk-service.exe` runs as LocalSystem. It keeps one helper,
//! `addesk-desktop.exe host --service`, running as SYSTEM in the active
//! console session, so the login screen, the lock screen and UAC prompts can
//! be seen and driven. It also sends Ctrl+Alt+Del when the helper asks.
//!
//! Commands: `install`, `uninstall`, `set-password`, `status` (as
//! administrator), `console` (the same supervision without installing, for
//! tests), and `run` (what the service manager starts).

#[cfg(windows)]
mod windows_main;

#[cfg(windows)]
fn main() {
    if let Err(e) = windows_main::run(std::env::args().skip(1).collect()) {
        eprintln!("addesk-service: {e}");
        std::process::exit(1);
    }
}

#[cfg(not(windows))]
fn main() {
    eprintln!("addesk-service is the Windows service. On Linux, own sessions come from `addesk-desktop broker` (docs/linux.md).");
    std::process::exit(2);
}
