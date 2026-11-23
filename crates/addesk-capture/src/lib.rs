//! Screen capture. One backend per platform, behind [`ScreenCapturer`].

#[cfg(windows)]
pub mod dxgi;

#[cfg(windows)]
pub use dxgi::{primary_screen_size, DxgiCapturer};

#[cfg(windows)]
pub mod gdi;

// Phase 7: the service's helper follows the login screen and UAC prompts.
#[cfg(windows)]
pub mod desktop;

pub mod resilient;

#[cfg(target_os = "linux")]
pub mod x11;

#[cfg(target_os = "linux")]
pub use x11::{is_wayland_session, x11_screen_size, X11Capturer, X11Source};

#[cfg(windows)]
pub use gdi::{grab_screen_gdi, make_process_dpi_aware};

/// One captured picture of the screen, as BGRA bytes, top row first.
#[derive(Debug, Clone)]
pub struct Frame {
    pub width: u32,
    pub height: u32,
    /// Bytes per row. May be larger than `width * 4` because of padding.
    pub stride: u32,
    pub data: Vec<u8>,
}

#[derive(Debug)]
pub enum CaptureError {
    /// Nothing on screen changed within the timeout. Not a failure.
    Timeout,
    /// Access to the screen was lost (for example a resolution change or a
    /// secure desktop). The capturer must be created again.
    AccessLost,
    /// Windows will not let us capture right now: the lock screen or another
    /// secure desktop is showing, the display is off, or the session is
    /// disconnected. Not a failure of ours; try again later
    /// ([`resilient::ResilientCapture`] does).
    Unavailable(String),
    Other(String),
}

impl CaptureError {
    /// True for conditions that pass on their own (worth retrying).
    pub fn is_transient(&self) -> bool {
        matches!(
            self,
            CaptureError::Timeout | CaptureError::AccessLost | CaptureError::Unavailable(_)
        )
    }
}

impl std::fmt::Display for CaptureError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CaptureError::Timeout => write!(f, "no new frame within the timeout"),
            CaptureError::AccessLost => write!(f, "screen access lost"),
            CaptureError::Unavailable(why) => write!(f, "screen unavailable for now: {why}"),
            CaptureError::Other(msg) => write!(f, "{msg}"),
        }
    }
}

impl std::error::Error for CaptureError {}

pub trait ScreenCapturer {
    /// Waits up to `timeout` for the next changed frame.
    fn next_frame(&mut self, timeout: std::time::Duration) -> Result<Frame, CaptureError>;
}
