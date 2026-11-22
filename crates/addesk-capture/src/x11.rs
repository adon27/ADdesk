//! X11 screen capture (phase 5): the root window, through MIT-SHM where the
//! X server offers it (same machine), else a plain `GetImage`.
//!
//! X11 reports no changes the way DXGI does (that would need DAMAGE), so
//! [`X11Capturer::next_frame`] grabs at up to [`MAX_FPS`] and compares each
//! picture with the last: an identical one counts as "unchanged". A grab of a
//! 1440p screen through shared memory costs a few milliseconds.

use std::time::{Duration, Instant};

use x11rb::connection::Connection;
use x11rb::protocol::shm::{self, ConnectionExt as _};
use x11rb::protocol::xproto::{ConnectionExt as _, ImageFormat, ImageOrder, Window};
use x11rb::rust_connection::RustConnection;

use crate::{CaptureError, Frame, ScreenCapturer};

/// At most this many grabs a second while waiting for a change.
pub const MAX_FPS: u32 = 60;

/// A System V shared memory segment, attached here and to the X server.
struct ShmSegment {
    id: i32,
    addr: *mut u8,
    len: usize,
    xid: shm::Seg,
}

// The segment is only touched from the capturer's own thread.
unsafe impl Send for ShmSegment {}

impl ShmSegment {
    fn new(conn: &RustConnection, len: usize) -> Result<Self, String> {
        // SAFETY: plain System V calls; the address is checked before use and
        // detached in `Drop`.
        unsafe {
            let id = libc::shmget(libc::IPC_PRIVATE, len, libc::IPC_CREAT | 0o600);
            if id < 0 {
                return Err(format!("shmget: {}", std::io::Error::last_os_error()));
            }
            let addr = libc::shmat(id, std::ptr::null(), 0);
            if addr as isize == -1 {
                let e = std::io::Error::last_os_error();
                libc::shmctl(id, libc::IPC_RMID, std::ptr::null_mut());
                return Err(format!("shmat: {e}"));
            }
            // From here on `Drop` cleans up if anything fails.
            let mut seg = Self { id, addr: addr as *mut u8, len, xid: 0 };
            seg.xid = conn.generate_id().map_err(|e| format!("generate id: {e}"))?;
            conn.shm_attach(seg.xid, id as u32, false)
                .map_err(|e| e.to_string())?
                .check()
                .map_err(|e| format!("shm attach: {e}"))?;
            // Marked for removal now: it disappears once both sides detach,
            // even if this process is killed.
            libc::shmctl(id, libc::IPC_RMID, std::ptr::null_mut());
            Ok(seg)
        }
    }

    fn bytes(&self) -> &[u8] {
        // SAFETY: `addr` points at `len` attached bytes until `Drop`.
        unsafe { std::slice::from_raw_parts(self.addr, self.len) }
    }
}

impl Drop for ShmSegment {
    fn drop(&mut self) {
        // SAFETY: detaching our own attachment; the id was already marked
        // for removal (or never attached to the server).
        unsafe {
            libc::shmdt(self.addr as *const libc::c_void);
            libc::shmctl(self.id, libc::IPC_RMID, std::ptr::null_mut());
        }
    }
}

/// Captures the root window of an X11 display.
pub struct X11Capturer {
    conn: RustConnection,
    root: Window,
    width: u16,
    height: u16,
    shm: Option<ShmSegment>,
    last: Option<Vec<u8>>,
    last_grab: Option<Instant>,
}

/// Why a display cannot be captured at all (not worth retrying).
fn fatal(msg: impl Into<String>) -> CaptureError {
    CaptureError::Other(msg.into())
}

/// A failed request on an open connection: the X server may have gone (it
/// restarts with a session) or the screen changed; reopen.
fn lost(_e: impl std::fmt::Display) -> CaptureError {
    CaptureError::AccessLost
}

impl X11Capturer {
    /// Opens the display in `DISPLAY` (or `display`, such as ":0"), with
    /// shared memory unless `ADDESK_X11_NO_SHM` is set.
    pub fn new(display: Option<&str>) -> Result<Self, CaptureError> {
        Self::open(display, std::env::var_os("ADDESK_X11_NO_SHM").is_none())
    }

    /// Opens a display; `use_shm: false` always uses plain `GetImage`.
    pub fn open(display: Option<&str>, use_shm: bool) -> Result<Self, CaptureError> {
        let (conn, screen_num) = x11rb::connect(display).map_err(|e| {
            let which = display.map(str::to_string).or_else(|| std::env::var("DISPLAY").ok());
            match which {
                None => fatal("no X11 display: DISPLAY is not set (sharing a screen needs an X11 session)"),
                Some(d) => CaptureError::Unavailable(format!("cannot open X11 display {d}: {e}")),
            }
        })?;
        let setup = conn.setup();
        let screen = &setup.roots[screen_num];
        if setup.image_byte_order != ImageOrder::LSB_FIRST {
            return Err(fatal("X11 display uses most-significant-byte-first images; not supported"));
        }
        let bpp = setup
            .pixmap_formats
            .iter()
            .find(|f| f.depth == screen.root_depth)
            .map(|f| (f.bits_per_pixel, f.scanline_pad));
        if !matches!(bpp, Some((32, 32))) || !(screen.root_depth == 24 || screen.root_depth == 32) {
            return Err(fatal(format!(
                "X11 display has depth {} with {:?} bits per pixel; only 24/32-bit colour at 32 bits per pixel is supported",
                screen.root_depth, bpp
            )));
        }
        let root = screen.root;
        let geo = conn.get_geometry(root).map_err(lost)?.reply().map_err(lost)?;
        let mut capturer = Self {
            conn,
            root,
            width: geo.width,
            height: geo.height,
            shm: None,
            last: None,
            last_grab: None,
        };
        if use_shm {
            capturer.shm = capturer.try_shm();
        }
        Ok(capturer)
    }

    /// The root window's size in pixels.
    pub fn size(&self) -> (u32, u32) {
        (self.width as u32, self.height as u32)
    }

    /// True when grabs go through shared memory.
    pub fn uses_shm(&self) -> bool {
        self.shm.is_some()
    }

    fn try_shm(&self) -> Option<ShmSegment> {
        let ok = self.conn.shm_query_version().ok()?.reply().is_ok();
        if !ok {
            return None;
        }
        ShmSegment::new(&self.conn, self.width as usize * self.height as usize * 4).ok()
    }

    /// One picture of the whole screen, now.
    pub fn grab(&mut self) -> Result<Frame, CaptureError> {
        // A size change: report it as a lost capture, so the caller reopens
        // and starts over with a key frame at the new size.
        let geo = self.conn.get_geometry(self.root).map_err(lost)?.reply().map_err(lost)?;
        if (geo.width, geo.height) != (self.width, self.height) {
            return Err(CaptureError::AccessLost);
        }
        let (w, h) = (self.width, self.height);
        let len = w as usize * h as usize * 4;
        let data = match &self.shm {
            Some(seg) => {
                self.conn
                    .shm_get_image(self.root, 0, 0, w, h, !0, ImageFormat::Z_PIXMAP.into(), seg.xid, 0)
                    .map_err(lost)?
                    .reply()
                    .map_err(lost)?;
                seg.bytes()[..len].to_vec()
            }
            None => {
                let reply = self
                    .conn
                    .get_image(ImageFormat::Z_PIXMAP, self.root, 0, 0, w, h, !0)
                    .map_err(lost)?
                    .reply()
                    .map_err(lost)?;
                if reply.data.len() < len {
                    return Err(fatal(format!("GetImage returned {} bytes, expected {len}", reply.data.len())));
                }
                let mut d = reply.data;
                d.truncate(len);
                d
            }
        };
        Ok(Frame { width: w as u32, height: h as u32, stride: w as u32 * 4, data: opaque(data) })
    }
}

/// Depth 24 leaves the fourth byte undefined (often 0); the frame is BGRA
/// and must be opaque.
fn opaque(mut data: Vec<u8>) -> Vec<u8> {
    for px in data.chunks_exact_mut(4) {
        px[3] = 255;
    }
    data
}

impl ScreenCapturer for X11Capturer {
    fn next_frame(&mut self, timeout: Duration) -> Result<Frame, CaptureError> {
        let deadline = Instant::now() + timeout;
        let interval = Duration::from_secs(1) / MAX_FPS;
        loop {
            if let Some(t) = self.last_grab {
                let next = t + interval;
                let now = Instant::now();
                if next > now {
                    if next > deadline {
                        std::thread::sleep(deadline.saturating_duration_since(now));
                        return Err(CaptureError::Timeout);
                    }
                    std::thread::sleep(next - now);
                }
            }
            self.last_grab = Some(Instant::now());
            let frame = self.grab()?;
            if self.last.as_deref() != Some(&frame.data[..]) {
                self.last = Some(frame.data.clone());
                return Ok(frame);
            }
            if Instant::now() >= deadline {
                return Err(CaptureError::Timeout);
            }
        }
    }
}

/// The X11 display in `DISPLAY`, for [`ResilientCapture`](crate::resilient::ResilientCapture).
pub struct X11Source {
    pub display: Option<String>,
}

impl crate::resilient::CaptureSource for X11Source {
    type Capturer = X11Capturer;
    fn open(&mut self) -> Result<X11Capturer, CaptureError> {
        X11Capturer::new(self.display.as_deref())
    }
    fn first_picture(&mut self, capturer: &mut X11Capturer) -> Result<Frame, CaptureError> {
        let frame = capturer.grab()?;
        capturer.last = Some(frame.data.clone());
        Ok(frame)
    }
}

/// The size of the X11 screen, without capturing.
pub fn x11_screen_size(display: Option<&str>) -> Result<(u32, u32), CaptureError> {
    X11Capturer::new(display).map(|c| c.size())
}

/// True if the desktop session is Wayland (`XDG_SESSION_TYPE`). There the X11
/// host would only see XWayland's own windows, not the desktop. (Not
/// `WAYLAND_DISPLAY`: WSLg and some X11 setups set it too.)
pub fn is_wayland_session() -> bool {
    std::env::var("XDG_SESSION_TYPE").is_ok_and(|t| t.eq_ignore_ascii_case("wayland"))
}
