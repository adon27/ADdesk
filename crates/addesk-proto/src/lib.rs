//! Message types shared by the controlling side (viewer) and the controlled side (host).
//!
//! These are plain Rust types for now. The wire encoding is chosen in phase 1.

/// Version of the session protocol. Both ends must agree on it.
pub const PROTOCOL_VERSION: u16 = 1;

/// A mouse button.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MouseButton {
    Left,
    Right,
    Middle,
}

/// An input event sent from the viewer to the host.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum InputEvent {
    /// Pointer position as a fraction of the host screen, 0.0 to 1.0 on each axis.
    /// Fractions keep the event valid when the viewer scales the picture.
    MouseMove { x: f32, y: f32 },
    MouseButton { button: MouseButton, pressed: bool },
    /// Wheel movement in notches. Positive `dy` scrolls up.
    MouseWheel { dx: i32, dy: i32 },
    /// A physical key, identified by its USB HID usage code so that
    /// keyboard layouts on the two machines do not have to match.
    Key { hid_usage: u16, pressed: bool },
}

/// Messages on the reliable control channel.
#[derive(Debug, Clone, PartialEq)]
pub enum ControlMessage {
    Hello { protocol_version: u16 },
    /// The host announces the size of the screen it is sending.
    ScreenInfo { width: u32, height: u32 },
    /// The viewer asks for a full picture, for example after packet loss.
    RequestKeyFrame,
    Bye,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hello_carries_the_current_version() {
        let hello = ControlMessage::Hello {
            protocol_version: PROTOCOL_VERSION,
        };
        assert_eq!(hello, ControlMessage::Hello { protocol_version: 1 });
    }
}
