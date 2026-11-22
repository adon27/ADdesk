//! USB HID usage code (keyboard/keypad page 0x07) to Windows PS/2 Set 1 scan
//! code. Using scan codes (not virtual keys) keeps injection independent of the
//! keyboard layout on either machine: a physical key on the viewer presses the
//! same physical key on the host.

/// A Windows scan code and whether it is an "extended" key (the 0xE0 prefix,
/// used by the right-hand modifiers, the arrow/navigation cluster, and others).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Scancode {
    pub code: u16,
    pub extended: bool,
}

const fn sc(code: u16) -> Scancode {
    Scancode {
        code,
        extended: false,
    }
}
const fn ext(code: u16) -> Scancode {
    Scancode {
        code,
        extended: true,
    }
}

/// Maps a HID usage code to a Windows scan code, or `None` if unmapped.
pub fn hid_to_scancode(hid: u16) -> Option<Scancode> {
    Some(match hid {
        // Letters a-z (HID 0x04..=0x1D).
        0x04 => sc(0x1E), // a
        0x05 => sc(0x30), // b
        0x06 => sc(0x2E), // c
        0x07 => sc(0x20), // d
        0x08 => sc(0x12), // e
        0x09 => sc(0x21), // f
        0x0A => sc(0x22), // g
        0x0B => sc(0x23), // h
        0x0C => sc(0x17), // i
        0x0D => sc(0x24), // j
        0x0E => sc(0x25), // k
        0x0F => sc(0x26), // l
        0x10 => sc(0x32), // m
        0x11 => sc(0x31), // n
        0x12 => sc(0x18), // o
        0x13 => sc(0x19), // p
        0x14 => sc(0x10), // q
        0x15 => sc(0x13), // r
        0x16 => sc(0x1F), // s
        0x17 => sc(0x14), // t
        0x18 => sc(0x16), // u
        0x19 => sc(0x2F), // v
        0x1A => sc(0x11), // w
        0x1B => sc(0x2D), // x
        0x1C => sc(0x15), // y
        0x1D => sc(0x2C), // z

        // Digits 1-9, 0 (HID 0x1E..=0x27).
        0x1E => sc(0x02),
        0x1F => sc(0x03),
        0x20 => sc(0x04),
        0x21 => sc(0x05),
        0x22 => sc(0x06),
        0x23 => sc(0x07),
        0x24 => sc(0x08),
        0x25 => sc(0x09),
        0x26 => sc(0x0A),
        0x27 => sc(0x0B),

        // Editing and whitespace.
        0x28 => sc(0x1C), // Enter
        0x29 => sc(0x01), // Escape
        0x2A => sc(0x0E), // Backspace
        0x2B => sc(0x0F), // Tab
        0x2C => sc(0x39), // Space

        // Punctuation.
        0x2D => sc(0x0C), // - _
        0x2E => sc(0x0D), // = +
        0x2F => sc(0x1A), // [ {
        0x30 => sc(0x1B), // ] }
        0x31 => sc(0x2B), // \ |
        0x33 => sc(0x27), // ; :
        0x34 => sc(0x28), // ' "
        0x35 => sc(0x29), // ` ~
        0x36 => sc(0x33), // , <
        0x37 => sc(0x34), // . >
        0x38 => sc(0x35), // / ?
        0x39 => sc(0x3A), // Caps Lock

        // Function keys.
        0x3A => sc(0x3B), // F1
        0x3B => sc(0x3C),
        0x3C => sc(0x3D),
        0x3D => sc(0x3E),
        0x3E => sc(0x3F),
        0x3F => sc(0x40),
        0x40 => sc(0x41),
        0x41 => sc(0x42),
        0x42 => sc(0x43),
        0x43 => sc(0x44), // F10
        0x44 => sc(0x57), // F11
        0x45 => sc(0x58), // F12

        // Navigation cluster (all extended).
        0x49 => ext(0x52), // Insert
        0x4A => ext(0x47), // Home
        0x4B => ext(0x49), // Page Up
        0x4C => ext(0x53), // Delete
        0x4D => ext(0x4F), // End
        0x4E => ext(0x51), // Page Down
        0x4F => ext(0x4D), // Right
        0x50 => ext(0x4B), // Left
        0x51 => ext(0x50), // Down
        0x52 => ext(0x48), // Up

        // Modifiers.
        0xE0 => sc(0x1D),  // Left Ctrl
        0xE1 => sc(0x2A),  // Left Shift
        0xE2 => sc(0x38),  // Left Alt
        0xE3 => ext(0x5B), // Left GUI (Windows)
        0xE4 => ext(0x1D), // Right Ctrl
        0xE5 => sc(0x36),  // Right Shift
        0xE6 => ext(0x38), // Right Alt (AltGr)
        0xE7 => ext(0x5C), // Right GUI

        _ => return None,
    })
}

/// HID usage (keyboard page) to Linux evdev key code, for usages 0x00..=0x73:
/// the kernel's own table (`hid_keyboard` in `drivers/hid/hid-input.c`).
/// 0 means no key. On X11 the keycode is this plus 8 ([`hid_to_x11_keycode`]).
#[rustfmt::skip]
const HID_TO_EVDEV: [u8; 0x74] = [
    0,   0,   0,   0,  30,  48,  46,  32,  18,  33,  34,  35,  23,  36,  37,  38, // 0x00
   50,  49,  24,  25,  16,  19,  31,  20,  22,  47,  17,  45,  21,  44,   2,   3, // 0x10
    4,   5,   6,   7,   8,   9,  10,  11,  28,   1,  14,  15,  57,  12,  13,  26, // 0x20
   27,  43,  43,  39,  40,  41,  51,  52,  53,  58,  59,  60,  61,  62,  63,  64, // 0x30
   65,  66,  67,  68,  87,  88,  99,  70, 119, 110, 102, 104, 111, 107, 109, 106, // 0x40
  105, 108, 103,  69,  98,  55,  74,  78,  96,  79,  80,  81,  75,  76,  77,  71, // 0x50
   72,  73,  82,  83,  86, 127, 116, 117, 183, 184, 185, 186, 187, 188, 189, 190, // 0x60
  191, 192, 193, 194,                                                             // 0x70
];

/// Maps a HID usage code to a Linux evdev key code (`KEY_*`), or `None`.
pub fn hid_to_evdev(hid: u16) -> Option<u16> {
    let code = match hid {
        0..=0x73 => HID_TO_EVDEV[hid as usize] as u16,
        // Modifiers: Ctrl, Shift, Alt, Meta; left then right.
        0xE0 => 29,
        0xE1 => 42,
        0xE2 => 56,
        0xE3 => 125,
        0xE4 => 97,
        0xE5 => 54,
        0xE6 => 100,
        0xE7 => 126,
        _ => 0,
    };
    (code != 0).then_some(code)
}

/// The X11 keycode for a HID usage on a server with the standard evdev
/// keycodes (Xorg's evdev and libinput drivers, Xvfb, Xwayland): evdev + 8.
pub fn hid_to_x11_keycode(hid: u16) -> Option<u8> {
    hid_to_evdev(hid).and_then(|c| u8::try_from(c + 8).ok())
}

/// Maps a typed character to the HID usage of the physical key that produces it
/// on a US layout. Shifted symbols map to the same key as their unshifted form
/// (`!` -> the `1` key): Shift arrives as its own key event, so the host gets
/// Shift + that key. Control characters 0x01..=0x1A (what some platforms report
/// for Ctrl+A..Ctrl+Z) map back to their letter.
pub fn char_to_hid(c: char) -> Option<u16> {
    let hid = match c {
        // Real control keys first: they sit inside the Ctrl+letter range below.
        '\n' | '\r' => 0x28,
        '\u{08}' => 0x2A,
        '\t' => 0x2B,
        'a'..='z' => 0x04 + (c as u16 - 'a' as u16),
        'A'..='Z' => 0x04 + (c as u16 - 'A' as u16),
        '\u{01}'..='\u{1A}' => 0x04 + (c as u16 - 1),
        '1'..='9' => 0x1E + (c as u16 - '1' as u16),
        '0' => 0x27,
        '!' => 0x1E,
        '@' => 0x1F,
        '#' => 0x20,
        '$' => 0x21,
        '%' => 0x22,
        '^' => 0x23,
        '&' => 0x24,
        '*' => 0x25,
        '(' => 0x26,
        ')' => 0x27,
        '\u{1b}' => 0x29,
        ' ' => 0x2C,
        '-' | '_' => 0x2D,
        '=' | '+' => 0x2E,
        '[' | '{' => 0x2F,
        ']' | '}' => 0x30,
        '\\' | '|' => 0x31,
        ';' | ':' => 0x33,
        '\'' | '"' => 0x34,
        '`' | '~' => 0x35,
        ',' | '<' => 0x36,
        '.' | '>' => 0x37,
        '/' | '?' => 0x38,
        '\u{7f}' => 0x4C,
        _ => return None,
    };
    Some(hid)
}

/// Maps the text of a key event (normally one character) to a HID usage.
pub fn text_to_hid(text: &str) -> Option<u16> {
    let mut chars = text.chars();
    let c = chars.next()?;
    if chars.next().is_some() {
        return None; // multi-character text is not a single physical key
    }
    char_to_hid(c)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn characters_map_to_physical_keys() {
        assert_eq!(char_to_hid('a'), Some(0x04));
        assert_eq!(char_to_hid('H'), Some(0x0B)); // same key as 'h'
        assert_eq!(char_to_hid('z'), Some(0x1D));
        assert_eq!(char_to_hid('1'), Some(0x1E));
        assert_eq!(char_to_hid('!'), Some(0x1E)); // shifted 1
        assert_eq!(char_to_hid('0'), Some(0x27));
        assert_eq!(char_to_hid(' '), Some(0x2C));
        assert_eq!(char_to_hid('?'), Some(0x38));
        assert_eq!(char_to_hid('\u{01}'), Some(0x04)); // Ctrl+A
        assert_eq!(char_to_hid('\u{1A}'), Some(0x1D)); // Ctrl+Z
        assert_eq!(char_to_hid('\n'), Some(0x28)); // Enter, not Ctrl+J
        assert_eq!(char_to_hid('\t'), Some(0x2B)); // Tab, not Ctrl+I
        assert_eq!(char_to_hid('\u{08}'), Some(0x2A)); // Backspace, not Ctrl+H
        assert_eq!(text_to_hid("q"), Some(0x14));
        assert_eq!(text_to_hid("ab"), None);
        assert_eq!(text_to_hid(""), None);
        assert_eq!(char_to_hid('é'), None);
    }

    #[test]
    fn every_mapped_character_has_a_scan_code() {
        for c in (0u8..=127).map(char::from) {
            if let Some(hid) = char_to_hid(c) {
                assert!(hid_to_scancode(hid).is_some(), "{c:?} -> hid {hid:#x} has no scan code");
            }
        }
    }

    #[test]
    fn known_keys_map_as_expected() {
        assert_eq!(hid_to_scancode(0x04), Some(sc(0x1E))); // a
        assert_eq!(hid_to_scancode(0x1D), Some(sc(0x2C))); // z
        assert_eq!(hid_to_scancode(0x28), Some(sc(0x1C))); // Enter
        assert_eq!(hid_to_scancode(0x2C), Some(sc(0x39))); // Space
        assert_eq!(hid_to_scancode(0xE1), Some(sc(0x2A))); // Left Shift
        assert_eq!(hid_to_scancode(0xE0), Some(sc(0x1D))); // Left Ctrl
    }

    #[test]
    fn extended_keys_are_flagged() {
        assert_eq!(hid_to_scancode(0x4F), Some(ext(0x4D))); // Right arrow
        assert_eq!(hid_to_scancode(0x4C), Some(ext(0x53))); // Delete
        assert!(hid_to_scancode(0xE6).unwrap().extended); // Right Alt
        assert!(!hid_to_scancode(0x04).unwrap().extended); // a is not extended
    }

    #[test]
    fn the_letter_block_is_complete_and_unique() {
        // Every HID letter maps, and no two share a scan code.
        let mut seen = std::collections::HashSet::new();
        for hid in 0x04..=0x1Du16 {
            let s = hid_to_scancode(hid).expect("letter should map");
            assert!(seen.insert(s.code), "duplicate scan code for hid {hid:#x}");
        }
    }

    #[test]
    fn unmapped_returns_none() {
        assert_eq!(hid_to_scancode(0x00), None);
        assert_eq!(hid_to_scancode(0xFFFF), None);
    }
}

#[cfg(test)]
mod evdev_tests {
    use super::*;

    #[test]
    fn evdev_matches_the_windows_scan_code_for_every_plain_key() {
        // For keys without the 0xE0 prefix, evdev codes are the set 1 scan
        // codes, so the two tables check each other.
        let mut checked = 0;
        for hid in 0..=0xFFu16 {
            if let Some(sc) = hid_to_scancode(hid) {
                if !sc.extended {
                    assert_eq!(hid_to_evdev(hid), Some(sc.code), "HID {hid:#x}");
                    checked += 1;
                }
            }
        }
        assert!(checked >= 65, "only {checked} keys compared");
    }

    #[test]
    fn extended_keys_have_their_own_evdev_codes() {
        // KEY_INSERT, KEY_HOME, KEY_PAGEUP, KEY_DELETE, KEY_END, KEY_PAGEDOWN,
        // KEY_RIGHT, KEY_LEFT, KEY_DOWN, KEY_UP.
        let nav = [(0x49, 110), (0x4A, 102), (0x4B, 104), (0x4C, 111), (0x4D, 107), (0x4E, 109), (0x4F, 106), (0x50, 105), (0x51, 108), (0x52, 103)];
        for (hid, evdev) in nav {
            assert_eq!(hid_to_evdev(hid), Some(evdev), "HID {hid:#x}");
        }
        // KEY_LEFTMETA, KEY_RIGHTCTRL, KEY_RIGHTALT, KEY_RIGHTMETA.
        assert_eq!(hid_to_evdev(0xE3), Some(125));
        assert_eq!(hid_to_evdev(0xE4), Some(97));
        assert_eq!(hid_to_evdev(0xE6), Some(100));
        assert_eq!(hid_to_evdev(0xE7), Some(126));
        // Every key the Windows side knows is known here too.
        for hid in 0..=0xFFu16 {
            if hid_to_scancode(hid).is_some() {
                assert!(hid_to_evdev(hid).is_some(), "HID {hid:#x} missing");
            }
        }
    }

    #[test]
    fn x11_keycodes_are_evdev_plus_eight() {
        assert_eq!(hid_to_x11_keycode(0x04), Some(38)); // a
        assert_eq!(hid_to_x11_keycode(0x28), Some(36)); // Return
        assert_eq!(hid_to_x11_keycode(0x00), None);
        assert_eq!(hid_to_x11_keycode(0x99), None);
    }
}
