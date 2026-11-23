//! Windows screen capture via DXGI Desktop Duplication.
//!
//! Captures the primary monitor. The GPU hands us a texture for each changed
//! frame; we copy it to a CPU-readable staging texture, read the pixels as
//! BGRA, and hand back a [`Frame`]. When the desktop changes underneath us
//! (resolution change, a lock screen, a full-screen app taking the output)
//! the duplication is lost and [`CaptureError::AccessLost`] is returned; the
//! caller makes a new capturer.

use std::time::Duration;

use windows::core::Interface;
use windows::Win32::Foundation::{E_ACCESSDENIED, E_FAIL, HMODULE};
use windows::Win32::Graphics::Direct3D::{D3D_DRIVER_TYPE_HARDWARE, D3D_FEATURE_LEVEL};
use windows::Win32::Graphics::Direct3D11::{
    D3D11CreateDevice, ID3D11Device, ID3D11DeviceContext, ID3D11Texture2D,
    D3D11_CPU_ACCESS_READ, D3D11_CREATE_DEVICE_FLAG, D3D11_MAPPED_SUBRESOURCE, D3D11_MAP_READ,
    D3D11_SDK_VERSION, D3D11_TEXTURE2D_DESC, D3D11_USAGE_STAGING,
};
use windows::Win32::Graphics::Dxgi::Common::{DXGI_FORMAT_B8G8R8A8_UNORM, DXGI_SAMPLE_DESC};
use windows::Win32::Graphics::Dxgi::{
    IDXGIDevice, IDXGIOutput, IDXGIOutput1, IDXGIOutputDuplication, IDXGIResource,
    DXGI_ERROR_ACCESS_DENIED, DXGI_ERROR_ACCESS_LOST, DXGI_ERROR_DEVICE_REMOVED, DXGI_ERROR_INVALID_CALL,
    DXGI_ERROR_DEVICE_RESET, DXGI_ERROR_NOT_CURRENTLY_AVAILABLE, DXGI_ERROR_SESSION_DISCONNECTED,
    DXGI_ERROR_WAIT_TIMEOUT, DXGI_OUTDUPL_DESC, DXGI_OUTDUPL_FRAME_INFO,
};

use crate::{CaptureError, Frame, ScreenCapturer};

/// Sorts a Windows error from opening or reading the duplication: conditions
/// that pass on their own (secure desktop, display off, disconnected session,
/// a lost or reset GPU device) are retryable; anything else is fatal.
fn classify(what: &str, e: windows::core::Error) -> CaptureError {
    let code = e.code();
    if code == DXGI_ERROR_ACCESS_LOST || code == DXGI_ERROR_DEVICE_REMOVED || code == DXGI_ERROR_DEVICE_RESET {
        CaptureError::AccessLost
    } else if code == E_ACCESSDENIED
        || code == DXGI_ERROR_ACCESS_DENIED
        || code == DXGI_ERROR_NOT_CURRENTLY_AVAILABLE
        || code == DXGI_ERROR_SESSION_DISCONNECTED
    {
        CaptureError::Unavailable(format!("{what}: {e}"))
    } else {
        CaptureError::Other(format!("{what}: {e}"))
    }
}

/// Sorts an error from `AcquireNextFrame`. `DXGI_ERROR_INVALID_CALL` there
/// means the duplication itself is no longer usable (seen after an idle host
/// sat through display changes on a two-monitor PC, 2026-11-22): it is
/// handled like a lost access, by creating the duplication again, instead of
/// ending capture for good.
fn acquire_error(e: windows::core::Error) -> CaptureError {
    match e.code() {
        c if c == DXGI_ERROR_WAIT_TIMEOUT => CaptureError::Timeout,
        c if c == DXGI_ERROR_INVALID_CALL => CaptureError::AccessLost,
        _ => classify("AcquireNextFrame", e),
    }
}

/// A D3D11 device and context on the default adapter.
unsafe fn create_device() -> Result<(ID3D11Device, ID3D11DeviceContext), CaptureError> { unsafe {
    let mut device: Option<ID3D11Device> = None;
    let mut context: Option<ID3D11DeviceContext> = None;
    D3D11CreateDevice(
        None,
        D3D_DRIVER_TYPE_HARDWARE,
        HMODULE::default(),
        D3D11_CREATE_DEVICE_FLAG(0),
        None,
        D3D11_SDK_VERSION,
        Some(&mut device),
        Some(&mut D3D_FEATURE_LEVEL::default()),
        Some(&mut context),
    )
    .map_err(|e| CaptureError::Other(format!("D3D11CreateDevice failed: {e}")))?;
    let device = device.ok_or_else(|| CaptureError::Other("no D3D11 device".into()))?;
    let context = context.ok_or_else(|| CaptureError::Other("no D3D11 context".into()))?;
    Ok((device, context))
}}

/// Output 0 of the device's adapter: the screen we capture.
unsafe fn primary_output(device: &ID3D11Device) -> Result<IDXGIOutput, CaptureError> { unsafe {
    let dxgi_device: IDXGIDevice = device
        .cast()
        .map_err(|e| CaptureError::Other(format!("cast to IDXGIDevice: {e}")))?;
    let adapter = dxgi_device
        .GetAdapter()
        .map_err(|e| CaptureError::Other(format!("GetAdapter: {e}")))?;
    adapter
        .EnumOutputs(0)
        .map_err(|e| CaptureError::Other(format!("EnumOutputs(0): {e}")))
}}

/// The size in pixels of the screen [`DxgiCapturer`] captures, read from the
/// display output. Needs no duplication, so it works even while capture is
/// refused (lock screen, display off). Physical pixels if the process is DPI
/// aware ([`crate::make_process_dpi_aware`]).
pub fn primary_screen_size() -> Result<(u32, u32), CaptureError> {
    unsafe {
        let (device, _context) = create_device()?;
        let desc = primary_output(&device)?
            .GetDesc()
            .map_err(|e| CaptureError::Other(format!("output GetDesc: {e}")))?;
        let r = desc.DesktopCoordinates;
        Ok(((r.right - r.left).max(0) as u32, (r.bottom - r.top).max(0) as u32))
    }
}

/// A DXGI Desktop Duplication capturer for the primary monitor.
pub struct DxgiCapturer {
    device: ID3D11Device,
    context: ID3D11DeviceContext,
    duplication: IDXGIOutputDuplication,
    /// Reused CPU-readable texture; recreated when the frame size changes.
    staging: Option<(ID3D11Texture2D, u32, u32)>,
    /// True while we hold a frame that must be released before the next acquire.
    frame_held: bool,
    /// Frames acquired so far (for diagnostics).
    acquires: u64,
}

impl DxgiCapturer {
    /// Creates a capturer for the primary monitor (output 0 of adapter 0).
    pub fn new() -> Result<Self, CaptureError> {
        // Phase 7: the service's helper captures whichever desktop has input
        // (the login screen, a UAC prompt). A desktop switch shows up as
        // access lost, and the reopen lands here again.
        if crate::desktop::follows_input_desktop() {
            match crate::desktop::attach_to_input_desktop() {
                Ok(name) => eprintln!("capture: on the {name} desktop"),
                Err(e) => eprintln!("capture: {e}"),
            }
        }
        unsafe {
            let (device, context) = create_device()?;
            let duplication = Self::create_duplication(&device)?;

            Ok(Self {
                device,
                context,
                duplication,
                staging: None,
                frame_held: false,
                acquires: 0,
            })
        }
    }

    /// Replaces this capturer with a fresh one, for example after
    /// [`CaptureError::AccessLost`]. Only one duplication of an output can exist
    /// in a process at a time (a second `DuplicateOutput` fails with
    /// E_INVALIDARG), so the old one is dropped *before* the new one is made.
    /// Use this instead of `capturer = DxgiCapturer::new()?`, which builds the
    /// new one while the old one is still alive.
    pub fn recreate(self) -> Result<Self, CaptureError> {
        drop(self);
        Self::new()
    }

    /// The size of the captured screen in pixels, without waiting for a frame.
    pub fn size(&self) -> (u32, u32) {
        let desc: DXGI_OUTDUPL_DESC = unsafe { self.duplication.GetDesc() };
        (desc.ModeDesc.Width, desc.ModeDesc.Height)
    }

    unsafe fn create_duplication(
        device: &ID3D11Device,
    ) -> Result<IDXGIOutputDuplication, CaptureError> { unsafe {
        let output1: IDXGIOutput1 = primary_output(device)?
            .cast()
            .map_err(|e| CaptureError::Other(format!("cast to IDXGIOutput1: {e}")))?;
        output1
            .DuplicateOutput(device)
            .map_err(|e| classify("DuplicateOutput", e))
    }}

    /// Ensures the staging texture matches `width`x`height`, creating it if needed.
    unsafe fn ensure_staging(
        &mut self,
        width: u32,
        height: u32,
    ) -> Result<ID3D11Texture2D, CaptureError> { unsafe {
        if let Some((tex, w, h)) = &self.staging {
            if *w == width && *h == height {
                return Ok(tex.clone());
            }
        }
        let desc = D3D11_TEXTURE2D_DESC {
            Width: width,
            Height: height,
            MipLevels: 1,
            ArraySize: 1,
            Format: DXGI_FORMAT_B8G8R8A8_UNORM,
            SampleDesc: DXGI_SAMPLE_DESC {
                Count: 1,
                Quality: 0,
            },
            Usage: D3D11_USAGE_STAGING,
            BindFlags: 0,
            CPUAccessFlags: D3D11_CPU_ACCESS_READ.0 as u32,
            MiscFlags: 0,
        };
        let mut tex: Option<ID3D11Texture2D> = None;
        self.device
            .CreateTexture2D(&desc, None, Some(&mut tex))
            .map_err(|e| CaptureError::Other(format!("CreateTexture2D (staging): {e}")))?;
        let tex = tex.ok_or_else(|| CaptureError::Other("no staging texture".into()))?;
        self.staging = Some((tex.clone(), width, height));
        Ok(tex)
    }}

    /// Releases a held frame, if any. Safe to call when none is held.
    unsafe fn release(&mut self) { unsafe {
        if self.frame_held {
            let _ = self.duplication.ReleaseFrame();
            self.frame_held = false;
        }
    }}
}

impl ScreenCapturer for DxgiCapturer {
    fn next_frame(&mut self, timeout: Duration) -> Result<Frame, CaptureError> {
        unsafe {
            // A frame from the previous call must be released first.
            self.release();

            let timeout_ms = timeout.as_millis().min(u32::MAX as u128) as u32;
            let mut info = DXGI_OUTDUPL_FRAME_INFO::default();
            let mut resource: Option<IDXGIResource> = None;

            self.duplication
                .AcquireNextFrame(timeout_ms, &mut info, &mut resource)
                .map_err(acquire_error)?;
            self.frame_held = true;
            self.acquires += 1;
            let debug = std::env::var_os("ADDESK_CAPTURE_DEBUG").is_some();

            // LastPresentTime == 0 means only the mouse pointer changed: the
            // desktop image is the same as last time. Report "no new frame" so
            // callers don't copy and re-encode an identical picture.
            let pointer_only = info.LastPresentTime == 0;
            if pointer_only && !debug {
                self.release();
                return Err(CaptureError::Timeout);
            }

            let resource = resource.ok_or_else(|| {
                CaptureError::Other("AcquireNextFrame returned no resource".into())
            })?;
            let frame_tex: ID3D11Texture2D = resource
                .cast()
                .map_err(|e| CaptureError::Other(format!("cast frame to texture: {e}")))?;

            let mut desc = D3D11_TEXTURE2D_DESC::default();
            frame_tex.GetDesc(&mut desc);
            let width = desc.Width;
            let height = desc.Height;

            let staging = self.ensure_staging(width, height)?;
            self.context.CopyResource(&staging, &frame_tex);

            let mut mapped = D3D11_MAPPED_SUBRESOURCE::default();
            self.context
                .Map(&staging, 0, D3D11_MAP_READ, 0, Some(&mut mapped))
                .map_err(|e| CaptureError::Other(format!("Map staging: {e}")))?;

            let row_bytes = (width as usize) * 4;
            let mut data = vec![0u8; row_bytes * height as usize];
            let src = mapped.pData as *const u8;
            let pitch = mapped.RowPitch as usize;
            for y in 0..height as usize {
                let src_row = src.add(y * pitch);
                let dst = &mut data[y * row_bytes..(y + 1) * row_bytes];
                std::ptr::copy_nonoverlapping(src_row, dst.as_mut_ptr(), row_bytes);
            }

            self.context.Unmap(&staging, 0);
            self.release();

            if width == 0 || height == 0 {
                return Err(CaptureError::Other(E_FAIL.message()));
            }

            if debug {
                let nonzero = data.chunks_exact(4).filter(|p| p[0] | p[1] | p[2] != 0).count();
                eprintln!(
                    "capture: acquire #{} last_present={} accumulated={} pointer_only={} \
                     image_nonzero={:.1}%",
                    self.acquires,
                    info.LastPresentTime,
                    info.AccumulatedFrames,
                    pointer_only,
                    nonzero as f64 * 100.0 / (data.len() / 4) as f64
                );
                if pointer_only {
                    return Err(CaptureError::Timeout);
                }
            }

            Ok(Frame {
                width,
                height,
                stride: width * 4,
                data,
            })
        }
    }
}

impl Drop for DxgiCapturer {
    fn drop(&mut self) {
        unsafe { self.release() }
    }
}

#[cfg(test)]
mod error_tests {
    use super::*;

    #[test]
    fn an_invalid_call_from_acquire_recreates_the_duplication() {
        let e = acquire_error(windows::core::Error::from(DXGI_ERROR_INVALID_CALL));
        assert!(matches!(e, CaptureError::AccessLost), "{e}");
        assert!(e.is_transient());
    }

    #[test]
    fn acquire_errors_keep_their_meaning() {
        assert!(matches!(acquire_error(DXGI_ERROR_WAIT_TIMEOUT.into()), CaptureError::Timeout));
        assert!(matches!(acquire_error(DXGI_ERROR_ACCESS_LOST.into()), CaptureError::AccessLost));
        assert!(matches!(acquire_error(DXGI_ERROR_ACCESS_DENIED.into()), CaptureError::Unavailable(_)));
        assert!(matches!(acquire_error(E_FAIL.into()), CaptureError::Other(_)));
    }
}
