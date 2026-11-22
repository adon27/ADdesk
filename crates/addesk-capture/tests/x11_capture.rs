//! X11 capture against a real X server. Runs only when
//! `ADDESK_X11_TEST_DISPLAY` names a throwaway one (such as Xvfb):
//!
//!   Xvfb :99 -screen 0 1280x720x24 &
//!   ADDESK_X11_TEST_DISPLAY=:99 cargo test -p addesk-capture --test x11_capture
//!
//! It draws on that display, so never point it at a desktop in use.
#![cfg(target_os = "linux")]

use std::time::Duration;

use addesk_capture::{CaptureError, ScreenCapturer, X11Capturer};
use x11rb::connection::Connection;
use x11rb::protocol::xproto::{ConnectionExt, CreateWindowAux, WindowClass};
use x11rb::wrapper::ConnectionExt as _;
use x11rb::COPY_DEPTH_FROM_PARENT;

/// The tests share one X server: one at a time, or a window drawn by one
/// shows up as a change in another.
static ONE_AT_A_TIME: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn display() -> Option<String> {
    std::env::var("ADDESK_X11_TEST_DISPLAY").ok()
}

/// A window of one colour (0xRRGGBB) at (x, y), size w x h, shown.
fn show_window(display: &str, colour: u32, x: i16, y: i16, w: u16, h: u16) -> x11rb::rust_connection::RustConnection {
    let (conn, n) = x11rb::connect(Some(display)).unwrap();
    let root = conn.setup().roots[n].root;
    let win = conn.generate_id().unwrap();
    conn.create_window(
        COPY_DEPTH_FROM_PARENT,
        win,
        root,
        x,
        y,
        w,
        h,
        0,
        WindowClass::INPUT_OUTPUT,
        0,
        &CreateWindowAux::new().background_pixel(colour).override_redirect(1),
    )
    .unwrap();
    conn.map_window(win).unwrap();
    conn.sync().unwrap();
    std::thread::sleep(Duration::from_millis(200));
    conn
}

/// BGRA at (x, y).
fn pixel(frame: &addesk_capture::Frame, x: u32, y: u32) -> [u8; 4] {
    let i = (y * frame.stride + x * 4) as usize;
    frame.data[i..i + 4].try_into().unwrap()
}

#[test]
fn a_window_shows_up_in_the_capture_and_a_still_screen_is_unchanged() {
    let Some(d) = display() else {
        eprintln!("skipped: set ADDESK_X11_TEST_DISPLAY to a throwaway X server");
        return;
    };
    let _one = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    let _win = show_window(&d, 0x00c8_3214, 100, 50, 200, 120); // R=200 G=50 B=20

    for shm in [true, false] {
        let mut cap = X11Capturer::open(Some(&d), shm).expect("open display");
        assert_eq!(cap.uses_shm(), shm, "shared memory as asked");
        let frame = cap.next_frame(Duration::from_secs(1)).expect("first frame");
        let (w, h) = cap.size();
        assert_eq!((frame.width, frame.height), (w, h));
        assert_eq!(frame.data.len(), (frame.stride * frame.height) as usize);
        // Inside the window: B, G, R, opaque.
        assert_eq!(pixel(&frame, 150, 100), [20, 50, 200, 255], "window colour (shm {shm})");
        // Just outside it: not the window's colour.
        assert_ne!(pixel(&frame, 99, 49), [20, 50, 200, 255]);
        // Nothing moves: the next call reports no change.
        match cap.next_frame(Duration::from_millis(150)) {
            Err(CaptureError::Timeout) => {}
            other => panic!("expected no change, got {other:?}"),
        }
    }
}

#[test]
fn a_change_on_screen_is_reported() {
    let Some(d) = display() else { return };
    let _one = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    let mut cap = X11Capturer::new(Some(&d)).expect("open display");
    let _ = cap.next_frame(Duration::from_millis(200));
    let _ = cap.next_frame(Duration::from_millis(100));
    let _win = show_window(&d, 0x0010_e040, 400, 300, 50, 50);
    let frame = cap.next_frame(Duration::from_secs(1)).expect("the new window is a change");
    assert_eq!(pixel(&frame, 420, 320), [0x40, 0xe0, 0x10, 255]);
}

#[test]
fn no_display_is_fatal_and_a_missing_one_is_retryable() {
    if display().is_none() {
        return;
    }
    match X11Capturer::new(Some(":987")) {
        Err(CaptureError::Unavailable(_)) => {}
        Err(other) => panic!("a display that is not there yet should be retryable, got {other}"),
        Ok(_) => panic!("display :987 should not exist"),
    }
}
