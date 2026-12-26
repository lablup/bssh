use super::*;

/// The keys of `parts`, each of which arrives on its own, and then nothing.
fn keys_of(parts: &[&str]) -> Vec<String> {
    let mut keyboard = Keyboard::new();
    for part in parts {
        keyboard.add(part.as_bytes());
    }
    keyboard.add(b"");
    assert_eq!(keyboard.unread, b"");
    let name = |key: KeyEvent| match key.modifiers {
        KeyModifiers::NONE => key.code.to_string(),
        KeyModifiers::ALT => format!("Alt+{}", key.code),
        KeyModifiers::CONTROL => format!("Ctrl+{}", key.code),
        _ => format!("{key:?}"),
    };
    keyboard.keys.into_iter().map(name).collect()
}

#[test]
fn the_keys_of_the_tui_are_known() {
    for (bytes, expected) in [
        ("q?G", &["q", "?", "G"][..]),
        ("\x03", &["Ctrl+c"]),
        ("\x1b", &["Esc"]),
        ("\x1b\x1b", &["Esc", "Esc"]),
        ("\x1b[A\x1b[B\x1b[C\x1b[D", &["Up", "Down", "Right", "Left"]),
        ("\x1bOA\x1bOB\x1bOC\x1bOD", &["Up", "Down", "Right", "Left"]),
        ("\x1b[H\x1b[1~\x1b[7~\x1bOH", &["Home"; 4]),
        ("\x1b[F\x1b[4~\x1b[8~\x1bOF", &["End"; 4]),
        ("\x1b[5~\x1b[6~", &["Page Up", "Page Down"]),
        // With Shift.
        ("\x1b[1;2A\x1b[5;2~\x1bO2A", &["Up", "Page Up", "Up"]),
        ("\x1bq", &["Alt+q"]),
        // Keys without a meaning do not turn into others.
        ("\x1b[15~\x1bOP\x1b[<0;3;4M\r\t\0\x7f", &[]),
        ("가é😀q", &["q"]),
    ] {
        assert_eq!(keys_of(&[bytes]), expected, "{bytes:?}");
    }
}

#[test]
fn a_sequence_may_arrive_in_parts_but_need_not_end() {
    assert_eq!(keys_of(&["\x1b", "[", "5", "~q"]), ["Page Up", "q"]);
    for start in ["\x1b[", "\x1bO", "\x1b[1;"] {
        assert_eq!(keys_of(&[start]), [""; 0], "{start:?}");
        assert_eq!(keys_of(&[start, "", "q"]), ["q"], "{start:?}");
    }
    assert_eq!(keys_of(&[&format!("\x1b[{}", "1".repeat(99)), "q"]), ["q"]);
}

/// Alt+[ and Alt+O send such a start, and the next key may come at once.
#[test]
fn a_sequence_that_has_no_end_takes_no_other_key() {
    for start in ["\x1b[", "\x1bO", "\x1b[1;", "\x1b[7$"] {
        for (next, expected) in [("\x03", "Ctrl+c"), ("\x1b[A", "Up"), ("\x1b", "Esc")] {
            assert_eq!(
                keys_of(&[&format!("{start}{next}")]),
                [expected],
                "{start:?}"
            );
        }
    }
}

/// Something may have been pasted, and each key takes a while.
#[test]
fn ctrl_c_does_not_wait_for_other_keys() {
    let text = "x".repeat(5000);
    let mut keyboard = Keyboard::new();
    keyboard.add(text.as_bytes());
    assert_eq!(keyboard.keys.len(), MAX_KEYS);
    assert_eq!(keys_of(&[&text, "\x03"]), ["Ctrl+c"]);
    assert_eq!(keys_of(&["12\x033"]), ["Ctrl+c", "3"]);
}
