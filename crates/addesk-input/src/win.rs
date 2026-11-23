//! Windows input injection with `SendInput`.
//!
//! Keys are injected by scan code (layout independent); mouse moves are absolute
//! (a fraction of the primary screen). The injector tracks which keys and
//! buttons are currently held so they can all be released on disconnect — so a
//! dropped session never leaves a key stuck down on the host.

use std::collections::HashSet;

use addesk_proto::{InputEvent, MouseButton};
use windows::Win32::UI::Input::KeyboardAndMouse::{
    SendInput, INPUT, INPUT_0, INPUT_KEYBOARD, INPUT_MOUSE, KEYBDINPUT, KEYEVENTF_EXTENDEDKEY,
    KEYEVENTF_KEYUP, KEYEVENTF_SCANCODE, MOUSEINPUT, MOUSEEVENTF_ABSOLUTE, MOUSEEVENTF_HWHEEL,
    MOUSEEVENTF_LEFTDOWN, MOUSEEVENTF_LEFTUP, MOUSEEVENTF_MIDDLEDOWN, MOUSEEVENTF_MIDDLEUP,
    MOUSEEVENTF_MOVE, MOUSEEVENTF_RIGHTDOWN, MOUSEEVENTF_RIGHTUP, MOUSEEVENTF_WHEEL,
    MOUSE_EVENT_FLAGS, VIRTUAL_KEY,
};

use crate::scancode::hid_to_scancode;
use crate::InputInjector;

/// One wheel notch in Windows units.
const WHEEL_DELTA: i32 = 120;

/// Errors from the Windows injector.
#[derive(Debug)]
pub enum InjectError {
    /// No scan code is known for this HID usage code.
    UnmappedKey(u16),
    /// `SendInput` rejected the event (for example, blocked by the OS).
    SendInputBlocked,
}

impl std::fmt::Display for InjectError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            InjectError::UnmappedKey(h) => write!(f, "no scan code for HID usage {h:#x}"),
            InjectError::SendInputBlocked => write!(f, "SendInput was blocked"),
        }
    }
}

impl std::error::Error for InjectError {}

/// Maps a 0.0..=1.0 fraction to the 0..65535 absolute-coordinate range that
/// `SendInput` uses for the primary monitor.
pub fn fraction_to_absolute(f: f32) -> i32 {
    (f.clamp(0.0, 1.0) * 65535.0).round() as i32
}

/// Injects input on Windows via `SendInput`.
#[derive(Default)]
pub struct WinInjector {
    held_keys: HashSet<u16>,       // HID usage codes currently pressed
    held_buttons: HashSet<MouseButton>,
    /// Phase 7: move to the input desktop (login screen, UAC) as it changes.
    follow_desktop: bool,
    last_desktop_check: Option<std::time::Instant>,
}

/// How often a following injector checks which desktop has input.
const DESKTOP_CHECK_EVERY: std::time::Duration = std::time::Duration::from_millis(250);

impl WinInjector {
    pub fn new() -> Self {
        Self::default()
    }

    /// An injector for the service's helper (phase 7): it follows the input
    /// desktop, so input reaches the login screen and UAC prompts too. Use it
    /// on a thread that owns no windows.
    pub fn following_input_desktop() -> Self {
        Self { follow_desktop: true, ..Self::default() }
    }

    /// Moves to the input desktop if it is time to look (or `now_anyway`).
    fn follow(&mut self, now_anyway: bool) {
        if !self.follow_desktop {
            return;
        }
        let due = self.last_desktop_check.is_none_or(|t| t.elapsed() >= DESKTOP_CHECK_EVERY);
        if !(due || now_anyway) {
            return;
        }
        self.last_desktop_check = Some(std::time::Instant::now());
        let before = addesk_capture::desktop::thread_desktop_name();
        match addesk_capture::desktop::attach_to_input_desktop() {
            Ok(name) if before.as_deref() != Some(name.as_str()) => eprintln!("inject: now on the {name} desktop"),
            Ok(_) => {}
            Err(e) if now_anyway => eprintln!("inject: {e}"),
            Err(_) => {}
        }
    }

    /// Releases every key and button still held. Call this on disconnect.
    pub fn release_all(&mut self) {
        let keys: Vec<u16> = self.held_keys.drain().collect();
        for hid in keys {
            let _ = self.send_key(hid, false);
        }
        let buttons: Vec<MouseButton> = self.held_buttons.drain().collect();
        for button in buttons {
            let _ = self.send_button(button, false);
        }
    }

    fn send(input: INPUT) -> Result<(), InjectError> {
        let n = unsafe { SendInput(&[input], std::mem::size_of::<INPUT>() as i32) };
        if n == 1 {
            Ok(())
        } else {
            Err(InjectError::SendInputBlocked)
        }
    }

    fn send_key(&self, hid: u16, pressed: bool) -> Result<(), InjectError> {
        let sc = hid_to_scancode(hid).ok_or(InjectError::UnmappedKey(hid))?;
        let mut flags = KEYEVENTF_SCANCODE;
        if sc.extended {
            flags |= KEYEVENTF_EXTENDEDKEY;
        }
        if !pressed {
            flags |= KEYEVENTF_KEYUP;
        }
        let input = INPUT {
            r#type: INPUT_KEYBOARD,
            Anonymous: INPUT_0 {
                ki: KEYBDINPUT {
                    wVk: VIRTUAL_KEY(0),
                    wScan: sc.code,
                    dwFlags: flags,
                    time: 0,
                    dwExtraInfo: 0,
                },
            },
        };
        Self::send(input)
    }

    fn send_button(&self, button: MouseButton, pressed: bool) -> Result<(), InjectError> {
        let flags = match (button, pressed) {
            (MouseButton::Left, true) => MOUSEEVENTF_LEFTDOWN,
            (MouseButton::Left, false) => MOUSEEVENTF_LEFTUP,
            (MouseButton::Right, true) => MOUSEEVENTF_RIGHTDOWN,
            (MouseButton::Right, false) => MOUSEEVENTF_RIGHTUP,
            (MouseButton::Middle, true) => MOUSEEVENTF_MIDDLEDOWN,
            (MouseButton::Middle, false) => MOUSEEVENTF_MIDDLEUP,
        };
        Self::send(mouse_input(0, 0, 0, flags))
    }
}

/// Builds a mouse `INPUT`.
fn mouse_input(dx: i32, dy: i32, mouse_data: i32, flags: MOUSE_EVENT_FLAGS) -> INPUT {
    INPUT {
        r#type: INPUT_MOUSE,
        Anonymous: INPUT_0 {
            mi: MOUSEINPUT {
                dx,
                dy,
                mouseData: mouse_data as u32,
                dwFlags: flags,
                time: 0,
                dwExtraInfo: 0,
            },
        },
    }
}

impl InputInjector for WinInjector {
    type Error = InjectError;

    fn inject(&mut self, event: InputEvent) -> Result<(), InjectError> {
        self.follow(false);
        match self.inject_here(event) {
            // The desktop may have just changed (a UAC prompt opened): move
            // and try once more.
            Err(InjectError::SendInputBlocked) if self.follow_desktop => {
                self.follow(true);
                self.inject_here(event)
            }
            r => r,
        }
    }
}

impl WinInjector {
    fn inject_here(&mut self, event: InputEvent) -> Result<(), InjectError> {
        match event {
            InputEvent::MouseMove { x, y } => {
                let input = mouse_input(
                    fraction_to_absolute(x),
                    fraction_to_absolute(y),
                    0,
                    MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE,
                );
                WinInjector::send(input)
            }
            InputEvent::MouseButton { button, pressed } => {
                self.send_button(button, pressed)?;
                if pressed {
                    self.held_buttons.insert(button);
                } else {
                    self.held_buttons.remove(&button);
                }
                Ok(())
            }
            InputEvent::MouseWheel { dx, dy } => {
                if dy != 0 {
                    WinInjector::send(mouse_input(0, 0, dy * WHEEL_DELTA, MOUSEEVENTF_WHEEL))?;
                }
                if dx != 0 {
                    WinInjector::send(mouse_input(0, 0, dx * WHEEL_DELTA, MOUSEEVENTF_HWHEEL))?;
                }
                Ok(())
            }
            InputEvent::Key { hid_usage, pressed } => {
                self.send_key(hid_usage, pressed)?;
                if pressed {
                    self.held_keys.insert(hid_usage);
                } else {
                    self.held_keys.remove(&hid_usage);
                }
                Ok(())
            }
        }
    }
}

/// Checks that injection reaches the OS without typing anything anywhere:
///
/// 1. Moves the pointer to the screen centre through [`WinInjector`] and reads
///    it back with `GetCursorPos`, then puts the pointer back where it was.
/// 2. Presses Left Ctrl by scan code, checks `GetAsyncKeyState` sees it down,
///    releases it, and checks it is up again.
///
/// Returns a line per check; `Err` if any check fails.
pub fn self_test() -> Result<Vec<String>, String> {
    use windows::Win32::Foundation::POINT;
    use windows::Win32::UI::Input::KeyboardAndMouse::{GetAsyncKeyState, VK_CONTROL};
    use windows::Win32::UI::WindowsAndMessaging::{
        GetCursorPos, GetSystemMetrics, SetCursorPos, SM_CXSCREEN, SM_CYSCREEN,
    };

    let mut report = Vec::new();
    let mut inj = WinInjector::new();

    // 1. Absolute mouse move.
    let mut original = POINT::default();
    unsafe { GetCursorPos(&mut original) }.map_err(|e| format!("GetCursorPos: {e}"))?;
    let (sw, sh) = unsafe { (GetSystemMetrics(SM_CXSCREEN), GetSystemMetrics(SM_CYSCREEN)) };
    inj.inject(InputEvent::MouseMove { x: 0.5, y: 0.5 })
        .map_err(|e| format!("inject move: {e}"))?;
    std::thread::sleep(std::time::Duration::from_millis(50));
    let mut moved = POINT::default();
    unsafe { GetCursorPos(&mut moved) }.map_err(|e| format!("GetCursorPos: {e}"))?;
    let _ = unsafe { SetCursorPos(original.x, original.y) };
    let (cx, cy) = (sw / 2, sh / 2);
    let mouse_ok = (moved.x - cx).abs() <= 2 && (moved.y - cy).abs() <= 2;
    report.push(format!(
        "mouse: moved to ({}, {}), expected centre ({cx}, {cy}) of {sw}x{sh} — {}",
        moved.x,
        moved.y,
        if mouse_ok { "PASS" } else { "FAIL" }
    ));

    // 2. Keyboard by scan code (Left Ctrl, HID 0xE0).
    let down = |inj: &mut WinInjector, pressed| {
        inj.inject(InputEvent::Key {
            hid_usage: 0xE0,
            pressed,
        })
    };
    down(&mut inj, true).map_err(|e| format!("inject ctrl down: {e}"))?;
    std::thread::sleep(std::time::Duration::from_millis(30));
    let held = unsafe { GetAsyncKeyState(VK_CONTROL.0 as i32) } as u16 & 0x8000 != 0;
    down(&mut inj, false).map_err(|e| format!("inject ctrl up: {e}"))?;
    std::thread::sleep(std::time::Duration::from_millis(30));
    let released = unsafe { GetAsyncKeyState(VK_CONTROL.0 as i32) } as u16 & 0x8000 == 0;
    let key_ok = held && released;
    report.push(format!(
        "keyboard: Left Ctrl down seen={held}, released={released} — {}",
        if key_ok { "PASS" } else { "FAIL" }
    ));

    // Nothing may stay held after the test.
    inj.release_all();

    if mouse_ok && key_ok {
        Ok(report)
    } else {
        Err(report.join("\n"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fraction_maps_across_the_full_range() {
        assert_eq!(fraction_to_absolute(0.0), 0);
        assert_eq!(fraction_to_absolute(1.0), 65535);
        assert_eq!(fraction_to_absolute(0.5), 32768);
        // Out-of-range fractions are clamped.
        assert_eq!(fraction_to_absolute(-1.0), 0);
        assert_eq!(fraction_to_absolute(2.0), 65535);
    }

    #[test]
    fn tracks_and_releases_held_keys_and_buttons() {
        // We don't call SendInput here (no inject): just check the bookkeeping
        // that drives release_all stays correct.
        let mut inj = WinInjector::new();
        inj.held_keys.insert(0x04);
        inj.held_buttons.insert(MouseButton::Left);
        assert_eq!(inj.held_keys.len(), 1);
        assert_eq!(inj.held_buttons.len(), 1);
        inj.release_all();
        assert!(inj.held_keys.is_empty());
        assert!(inj.held_buttons.is_empty());
    }
}
