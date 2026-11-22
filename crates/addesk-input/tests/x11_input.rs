//! XTEST injection against a real X server. Runs only when
//! `ADDESK_X11_TEST_DISPLAY` names a throwaway one (such as Xvfb):
//!
//!   Xvfb :99 -screen 0 1280x720x24 &
//!   ADDESK_X11_TEST_DISPLAY=:99 cargo test -p addesk-input --test x11_input
//!
//! It moves the pointer and types on that display, so never point it at a
//! desktop in use.
#![cfg(target_os = "linux")]

use std::time::{Duration, Instant};

use addesk_input::{InputInjector, X11Injector};
use addesk_proto::{InputEvent, MouseButton};
use x11rb::connection::Connection;
use x11rb::protocol::xproto::{ConnectionExt, CreateWindowAux, EventMask, InputFocus, WindowClass};
use x11rb::protocol::Event;
use x11rb::rust_connection::RustConnection;
use x11rb::wrapper::ConnectionExt as _;
use x11rb::COPY_DEPTH_FROM_PARENT;

fn display() -> Option<String> {
    std::env::var("ADDESK_X11_TEST_DISPLAY").ok()
}

static ONE_AT_A_TIME: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// A focused full-screen window that records keys and buttons.
fn listening_window(d: &str) -> (RustConnection, u32) {
    let (conn, n) = x11rb::connect(Some(d)).unwrap();
    let screen = &conn.setup().roots[n];
    let (root, w, h) = (screen.root, screen.width_in_pixels, screen.height_in_pixels);
    let win = conn.generate_id().unwrap();
    let mask = EventMask::KEY_PRESS | EventMask::KEY_RELEASE | EventMask::BUTTON_PRESS | EventMask::BUTTON_RELEASE;
    conn.create_window(
        COPY_DEPTH_FROM_PARENT,
        win,
        root,
        0,
        0,
        w,
        h,
        0,
        WindowClass::INPUT_OUTPUT,
        0,
        &CreateWindowAux::new().event_mask(mask).override_redirect(1).background_pixel(0),
    )
    .unwrap();
    conn.map_window(win).unwrap();
    conn.sync().unwrap();
    conn.set_input_focus(InputFocus::POINTER_ROOT, win, x11rb::CURRENT_TIME).unwrap();
    conn.sync().unwrap();
    (conn, root)
}

/// The next key or button event within a second: (kind, detail).
fn next_event(conn: &RustConnection) -> Option<(&'static str, u8)> {
    let until = Instant::now() + Duration::from_secs(1);
    while Instant::now() < until {
        match conn.poll_for_event().unwrap() {
            Some(Event::KeyPress(e)) => return Some(("key down", e.detail)),
            Some(Event::KeyRelease(e)) => return Some(("key up", e.detail)),
            Some(Event::ButtonPress(e)) => return Some(("button down", e.detail)),
            Some(Event::ButtonRelease(e)) => return Some(("button up", e.detail)),
            Some(_) => {}
            None => std::thread::sleep(Duration::from_millis(5)),
        }
    }
    None
}

#[test]
fn moves_clicks_wheel_and_keys_reach_the_x_server() {
    let Some(d) = display() else {
        eprintln!("skipped: set ADDESK_X11_TEST_DISPLAY to a throwaway X server");
        return;
    };
    let _one = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    let (conn, root) = listening_window(&d);
    let mut inj = X11Injector::new(Some(&d)).expect("XTEST");

    // An absolute move lands where the fraction says.
    let screen = &conn.setup().roots[0];
    let (w, h) = (screen.width_in_pixels as f32, screen.height_in_pixels as f32);
    inj.inject(InputEvent::MouseMove { x: 0.5, y: 0.25 }).unwrap();
    conn.sync().unwrap();
    let p = conn.query_pointer(root).unwrap().reply().unwrap();
    assert_eq!((p.root_x, p.root_y), (((w - 1.0) * 0.5).round() as i16, ((h - 1.0) * 0.25).round() as i16));

    // The 'a' key (HID 0x04) is X keycode 38 on an evdev keymap.
    inj.inject(InputEvent::Key { hid_usage: 0x04, pressed: true }).unwrap();
    inj.inject(InputEvent::Key { hid_usage: 0x04, pressed: false }).unwrap();
    assert_eq!(next_event(&conn), Some(("key down", 38)));
    assert_eq!(next_event(&conn), Some(("key up", 38)));

    // A right click, then one notch of wheel up and one to the right.
    inj.inject(InputEvent::MouseButton { button: MouseButton::Right, pressed: true }).unwrap();
    inj.inject(InputEvent::MouseButton { button: MouseButton::Right, pressed: false }).unwrap();
    assert_eq!(next_event(&conn), Some(("button down", 3)));
    assert_eq!(next_event(&conn), Some(("button up", 3)));
    inj.inject(InputEvent::MouseWheel { dx: 1, dy: 1 }).unwrap();
    assert_eq!(next_event(&conn), Some(("button down", 4)));
    assert_eq!(next_event(&conn), Some(("button up", 4)));
    assert_eq!(next_event(&conn), Some(("button down", 7)));
    assert_eq!(next_event(&conn), Some(("button up", 7)));

    // A key and a button left held are released at the end of a session.
    inj.inject(InputEvent::Key { hid_usage: 0xE1, pressed: true }).unwrap(); // Left Shift: keycode 50
    inj.inject(InputEvent::MouseButton { button: MouseButton::Left, pressed: true }).unwrap();
    assert_eq!(next_event(&conn), Some(("key down", 50)));
    assert_eq!(next_event(&conn), Some(("button down", 1)));
    inj.release_all();
    let mut released = vec![next_event(&conn), next_event(&conn)];
    released.sort();
    assert_eq!(released, vec![Some(("button up", 1)), Some(("key up", 50))]);
    assert_eq!(next_event(&conn), None, "nothing else");
}

#[test]
fn an_unknown_key_is_an_error_not_a_wrong_key() {
    let Some(d) = display() else { return };
    let _one = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    let mut inj = X11Injector::new(Some(&d)).expect("XTEST");
    assert!(inj.inject(InputEvent::Key { hid_usage: 0x99, pressed: true }).is_err());
}
