use super::*;

/// The rows of `parts` for a terminal with `width` columns.
fn rows(parts: &[&[u8]], width: Option<usize>, is_dimmed: bool) -> String {
    let mut rows = OutputBox::with_width(width, is_dimmed);
    let mut output = Vec::new();
    for part in parts {
        rows.push(part, &mut output);
    }
    rows.finish(&mut output);
    String::from_utf8(output).unwrap()
}

#[test]
fn lines_are_indented_however_they_arrive() {
    for (text, expected) in [
        ("", ""),
        ("a", "  a\n"),
        ("a\n", "  a\n"),
        ("a\n\nb\n\n", "  a\n  \n  b\n  \n"),
        ("a\r\nb\r", "  a\n  b\r\n"),
        ("a\r\r\nb\rc\n", "  a\r\n  b\rc\n"),
        ("\r\n\r", "  \n  \r\n"),
        ("\u{d55c}\u{ae00}\n", "  \u{d55c}\u{ae00}\n"),
    ] {
        let bytes = text.as_bytes();
        for size in 1..=bytes.len().max(1) {
            let parts: Vec<_> = bytes.chunks(size).collect();
            assert_eq!(rows(&parts, None, false), expected, "{text:?} {size}");
        }
    }
}

#[test]
fn bytes_that_are_no_text_are_replaced_as_in_one_piece() {
    for bytes in [
        &b"a\xffb\xe2\x82"[..],
        b"\xe2\x82\xac\xe2\x82\n\xf0\x9f\x98",
        b"\xf0\x9f\x98\x80\xc3(\r\n\x80",
    ] {
        let text = String::from_utf8_lossy(bytes).into_owned();
        for width in [None, Some(6)] {
            let expected = rows(&[text.as_bytes()], width, true);
            for size in 1..=bytes.len() {
                let parts: Vec<_> = bytes.chunks(size).collect();
                assert_eq!(rows(&parts, width, true), expected, "{bytes:?} {size}");
            }
        }
    }
}

#[test]
fn lines_are_wrapped_for_a_terminal() {
    // Four columns are left free.
    assert_eq!(rows(&[b"abcdef\ng"], Some(8), false), "  abcd\n  ef\n  g\n");
    // No row follows a line that just fits.
    assert_eq!(rows(&[b"abcd\ng"], Some(8), false), "  abcd\n  g\n");
    assert_eq!(rows(&[b"ab", b"cd", b"e"], Some(8), false), "  abcd\n  e\n");
    let dimmed = "  \x1b[2mabcd\x1b[0m\n  \x1b[2me\x1b[0m\n";
    assert_eq!(rows(&[b"abc", b"de\n"], Some(8), true), dimmed);
    // Two columns each, and one for a mark.
    let text = "\u{d55c}\u{ae00}e\u{301}".as_bytes();
    assert_eq!(
        rows(&[text], Some(8), false),
        "  \u{d55c}\u{ae00}\n  e\u{301}\n"
    );
}

#[test]
fn output_is_wrapped_also_on_the_narrowest_terminal() {
    for width in 0..=5 {
        let text = rows(&["a\u{d55c}b".as_bytes()], Some(width), false);
        assert_eq!(text, "  a\n  \u{d55c}\n  b\n", "{width}");
    }
    // Three columns, and the only one with more than two.
    let text = rows(&["a\u{17d8}b".as_bytes()], Some(0), false);
    assert_eq!(text, "  a\n  \u{17d8}\n  b\n");
    // A character without a column before it changes nothing, however they arrive.
    let expected = "  \u{200b}\u{17d8}\n  b\n";
    for parts in [&["\u{200b}\u{17d8}b"][..], &["\u{200b}", "\u{17d8}", "b"]] {
        let parts: Vec<_> = parts.iter().map(|part| part.as_bytes()).collect();
        assert_eq!(rows(&parts, Some(0), false), expected, "{parts:?}");
    }
}

/// The time used to grow with the square of the length, to minutes.
#[test]
fn a_long_line_is_wrapped_at_once() {
    let line = "x".repeat(4_000_000);
    let start = std::time::Instant::now();
    let text = rows(&[line.as_bytes()], Some(80), false);
    assert_eq!(text.lines().count(), 4_000_000_usize.div_ceil(76));
    assert_eq!(text.matches('x').count(), line.len());
    assert!(start.elapsed() < std::time::Duration::from_secs(20));
}
