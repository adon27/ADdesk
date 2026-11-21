//! A one-off GDI grab of the screen, for the first picture of a session.
//!
//! DXGI Desktop Duplication only reports *changes*: the first acquire after the
//! duplication is opened carries no image (it is flagged pointer-only and is
//! all black), and after that a frame arrives only when something on screen
//! changes. On a still screen a new session would therefore show nothing. GDI's
//! `BitBlt` from the screen reads the current picture at any time, so the host
//! uses it once at the start of a session (and after capture is lost) and
//! DXGI for everything after.

use std::ffi::c_void;

use windows::Win32::Foundation::HWND;
use windows::Win32::Graphics::Gdi::{
    BitBlt, CreateCompatibleDC, CreateDIBSection, DeleteDC, DeleteObject, GdiFlush, GetDC,
    ReleaseDC, SelectObject, BITMAPINFO, BITMAPINFOHEADER, BI_RGB, CAPTUREBLT, DIB_RGB_COLORS,
    HGDIOBJ, SRCCOPY,
};

use crate::{CaptureError, Frame};

/// Makes this process per-monitor DPI aware (V2), so screen coordinates and GDI
/// grabs are in physical pixels, matching DXGI. Without it a process on a
/// scaled display (say 150%) sees a virtualized, smaller desktop. Call once at
/// startup; a second call (for example from the window library) is harmless.
pub fn make_process_dpi_aware() {
    use windows::Win32::UI::HiDpi::{
        SetProcessDpiAwarenessContext, DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2,
    };
    // Fails if awareness was already set (e.g. by a manifest); that is fine.
    let _ = unsafe { SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2) };
}

/// Copies the top-left `width` x `height` pixels of the screen (the primary
/// monitor) into a BGRA [`Frame`] with opaque alpha.
pub fn grab_screen_gdi(width: u32, height: u32) -> Result<Frame, CaptureError> {
    if width == 0 || height == 0 {
        return Err(CaptureError::Other("grab_screen_gdi: empty size".into()));
    }
    let (w, h) = (width as i32, height as i32);
    unsafe {
        let screen = GetDC(HWND::default());
        if screen.is_invalid() {
            return Err(CaptureError::Unavailable("GetDC(screen) failed".into()));
        }
        let mem = CreateCompatibleDC(screen);

        // A top-down (negative height) 32-bit DIB: rows come out top first and
        // the bytes are B, G, R, X — the same layout as DXGI frames.
        let info = BITMAPINFO {
            bmiHeader: BITMAPINFOHEADER {
                biSize: std::mem::size_of::<BITMAPINFOHEADER>() as u32,
                biWidth: w,
                biHeight: -h,
                biPlanes: 1,
                biBitCount: 32,
                biCompression: BI_RGB.0,
                ..Default::default()
            },
            ..Default::default()
        };
        let mut bits: *mut c_void = std::ptr::null_mut();
        let result = (|| -> Result<Frame, CaptureError> {
            let dib = CreateDIBSection(screen, &info, DIB_RGB_COLORS, &mut bits, None, 0)
                .map_err(|e| CaptureError::Other(format!("CreateDIBSection: {e}")))?;
            let old = SelectObject(mem, HGDIOBJ(dib.0));
            // CAPTUREBLT includes layered (e.g. semi-transparent) windows.
            let blt = BitBlt(mem, 0, 0, w, h, screen, 0, 0, SRCCOPY | CAPTUREBLT);
            let _ = GdiFlush();
            let frame = blt
                .map_err(|e| CaptureError::Unavailable(format!("BitBlt: {e}")))
                .map(|()| {
                    let len = (width * height * 4) as usize;
                    let mut data = std::slice::from_raw_parts(bits as *const u8, len).to_vec();
                    for px in data.chunks_exact_mut(4) {
                        px[3] = 255; // GDI leaves the X byte as 0
                    }
                    Frame {
                        width,
                        height,
                        stride: width * 4,
                        data,
                    }
                });
            SelectObject(mem, old);
            let _ = DeleteObject(HGDIOBJ(dib.0));
            frame
        })();
        let _ = DeleteDC(mem);
        ReleaseDC(HWND::default(), screen);
        result
    }
}
