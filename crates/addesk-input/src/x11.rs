//! X11 input injection with the XTEST extension (phase 5).
//!
//! Keys are injected by keycode (evdev + 8), so they stay positional like the
//! Windows scan codes: a physical key on the viewer presses the same physical
//! key on the host, whatever the layouts. Pointer moves are absolute over the
//! root window (all monitors), which is what the X11 capturer shares. Held
//! keys and buttons are tracked and released on [`X11Injector::release_all`].

use std::collections::HashSet;

use addesk_proto::{InputEvent, MouseButton};
use x11rb::connection::Connection;
use x11rb::protocol::xproto::{
    ConnectionExt as _, Window, BUTTON_PRESS_EVENT, BUTTON_RELEASE_EVENT, KEY_PRESS_EVENT, KEY_RELEASE_EVENT,
    MOTION_NOTIFY_EVENT,
};
use x11rb::protocol::xtest::ConnectionExt as _;
use x11rb::rust_connection::RustConnection;

use crate::scancode::hid_to_x11_keycode;
use crate::InputInjector;

/// Errors from the X11 injector.
#[derive(Debug)]
pub enum InjectError {
    /// No X keycode is known for this HID usage code.
    UnmappedKey(u16),
    /// The display could not be opened, or has no XTEST.
    Display(String),
    /// A request failed (the X server went away, for example).
    Request(String),
}

impl std::fmt::Display for InjectError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            InjectError::UnmappedKey(h) => write!(f, "no X11 keycode for HID usage {h:#x}"),
            InjectError::Display(e) => write!(f, "X11 input: {e}"),
            InjectError::Request(e) => write!(f, "X11 input request failed: {e}"),
        }
    }
}

impl std::error::Error for InjectError {}

fn req(e: impl std::fmt::Display) -> InjectError {
    InjectError::Request(e.to_string())
}

/// X11 button numbers: 1 left, 2 middle, 3 right.
fn button_number(b: MouseButton) -> u8 {
    match b {
        MouseButton::Left => 1,
        MouseButton::Middle => 2,
        MouseButton::Right => 3,
    }
}

/// The wheel as button clicks: 4 up, 5 down, 6 left, 7 right; one click per
/// notch. `dy > 0` scrolls up and `dx > 0` right, as on Windows.
pub fn wheel_buttons(dx: i32, dy: i32) -> Vec<u8> {
    let mut out = Vec::new();
    let vertical = if dy > 0 { 4 } else { 5 };
    out.extend(std::iter::repeat_n(vertical, dy.unsigned_abs() as usize));
    let horizontal = if dx > 0 { 7 } else { 6 };
    out.extend(std::iter::repeat_n(horizontal, dx.unsigned_abs() as usize));
    out
}

/// A pointer position as a fraction (0..=1) mapped onto `size` pixels.
pub fn fraction_to_pixel(f: f32, size: u16) -> i16 {
    let max = size.saturating_sub(1) as f32;
    (f.clamp(0.0, 1.0) * max).round() as i16
}

/// Injects input on an X11 display through XTEST.
pub struct X11Injector {
    conn: RustConnection,
    root: Window,
    width: u16,
    height: u16,
    held_keys: HashSet<u16>,
    held_buttons: HashSet<MouseButton>,
}

impl X11Injector {
    /// Opens `display` (or `DISPLAY`) and checks that it has XTEST.
    pub fn new(display: Option<&str>) -> Result<Self, InjectError> {
        let (conn, n) = x11rb::connect(display).map_err(|e| InjectError::Display(e.to_string()))?;
        conn.xtest_get_version(2, 2)
            .map_err(|e| InjectError::Display(e.to_string()))?
            .reply()
            .map_err(|e| InjectError::Display(format!("no XTEST extension ({e})")))?;
        let screen = &conn.setup().roots[n];
        let (root, width, height) = (screen.root, screen.width_in_pixels, screen.height_in_pixels);
        Ok(Self { conn, root, width, height, held_keys: HashSet::new(), held_buttons: HashSet::new() })
    }

    /// Releases every key and button still held. Call this on disconnect.
    pub fn release_all(&mut self) {
        let keys: Vec<u16> = self.held_keys.drain().collect();
        for hid in keys {
            let _ = self.fake_key(hid, false);
        }
        let buttons: Vec<MouseButton> = self.held_buttons.drain().collect();
        for b in buttons {
            let _ = self.fake(BUTTON_RELEASE_EVENT, button_number(b), 0, 0);
        }
        let _ = self.conn.flush();
    }

    fn fake(&self, kind: u8, detail: u8, x: i16, y: i16) -> Result<(), InjectError> {
        self.conn
            .xtest_fake_input(kind, detail, x11rb::CURRENT_TIME, self.root, x, y, 0)
            .map_err(req)?;
        Ok(())
    }

    fn fake_key(&self, hid: u16, pressed: bool) -> Result<(), InjectError> {
        let keycode = hid_to_x11_keycode(hid).ok_or(InjectError::UnmappedKey(hid))?;
        self.fake(if pressed { KEY_PRESS_EVENT } else { KEY_RELEASE_EVENT }, keycode, 0, 0)
    }

    /// The root window's size now (it can change with the screen layout).
    fn refresh_size(&mut self) -> Result<(), InjectError> {
        let geo = self.conn.get_geometry(self.root).map_err(req)?.reply().map_err(req)?;
        self.width = geo.width;
        self.height = geo.height;
        Ok(())
    }
}

impl InputInjector for X11Injector {
    type Error = InjectError;

    fn inject(&mut self, event: InputEvent) -> Result<(), InjectError> {
        match event {
            InputEvent::MouseMove { x, y } => {
                // A round trip, cheap on a local display; keeps moves right
                // after a resolution change.
                self.refresh_size()?;
                let (px, py) = (fraction_to_pixel(x, self.width), fraction_to_pixel(y, self.height));
                self.fake(MOTION_NOTIFY_EVENT, 0, px, py)?;
            }
            InputEvent::MouseButton { button, pressed } => {
                let kind = if pressed { BUTTON_PRESS_EVENT } else { BUTTON_RELEASE_EVENT };
                self.fake(kind, button_number(button), 0, 0)?;
                if pressed {
                    self.held_buttons.insert(button);
                } else {
                    self.held_buttons.remove(&button);
                }
            }
            InputEvent::MouseWheel { dx, dy } => {
                for b in wheel_buttons(dx, dy) {
                    self.fake(BUTTON_PRESS_EVENT, b, 0, 0)?;
                    self.fake(BUTTON_RELEASE_EVENT, b, 0, 0)?;
                }
            }
            InputEvent::Key { hid_usage, pressed } => {
                self.fake_key(hid_usage, pressed)?;
                if pressed {
                    self.held_keys.insert(hid_usage);
                } else {
                    self.held_keys.remove(&hid_usage);
                }
            }
        }
        self.conn.flush().map_err(req)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wheel_notches_become_button_clicks() {
        assert_eq!(wheel_buttons(0, 2), vec![4, 4]);
        assert_eq!(wheel_buttons(0, -1), vec![5]);
        assert_eq!(wheel_buttons(3, 0), vec![7, 7, 7]);
        assert_eq!(wheel_buttons(-1, 1), vec![4, 6]);
        assert!(wheel_buttons(0, 0).is_empty());
    }

    #[test]
    fn fractions_map_onto_the_screen_and_clamp() {
        assert_eq!(fraction_to_pixel(0.0, 1280), 0);
        assert_eq!(fraction_to_pixel(1.0, 1280), 1279);
        assert_eq!(fraction_to_pixel(0.5, 1281), 640);
        assert_eq!(fraction_to_pixel(-3.0, 720), 0);
        assert_eq!(fraction_to_pixel(7.0, 720), 719);
    }
}
