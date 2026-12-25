//! Time is passed in, so nothing here sleeps.

use super::*;

/// A buffer for host `h` and what it printed, at a time in milliseconds.
struct Fixture {
    lines: LineBuffer,
    start: Instant,
    output: Vec<u8>,
}

impl Fixture {
    fn new() -> Self {
        let start = Instant::now();
        Self {
            lines: LineBuffer::new("[h] ".to_string(), start),
            start,
            output: Vec::new(),
        }
    }

    fn at(&self, millis: u64) -> Instant {
        self.start + Duration::from_millis(millis)
    }

    /// One look at the output, which finds `bytes`.
    fn look(&mut self, millis: u64, bytes: impl AsRef<[u8]>) -> String {
        let now = self.at(millis);
        self.lines.push(bytes.as_ref(), now, &mut self.output);
        self.lines.print_due(now, &mut self.output);
        self.printed()
    }

    fn end(&mut self) -> String {
        self.lines.finish(&mut self.output);
        self.printed()
    }

    fn printed(&mut self) -> String {
        String::from_utf8(std::mem::take(&mut self.output)).unwrap()
    }
}

#[test]
fn a_line_in_two_parts_is_printed_once() {
    let mut host = Fixture::new();
    assert_eq!(host.look(0, "one\npar"), "[h] one\n");
    assert_eq!(host.look(150, ""), "");
    assert_eq!(host.look(199, "tial\r\n\nlast"), "[h] partial\n[h] \n");
    assert_eq!(host.end(), "[h] last\n");
    assert_eq!(host.end(), "");
}

#[test]
fn a_split_character_is_put_together() {
    let text = "a\u{e9}\u{20ac}\u{1f600}z\n".as_bytes();
    let expected = format!("[h] {}", std::str::from_utf8(text).unwrap());
    for split in 0..text.len() {
        let mut host = Fixture::new();
        let mut printed = host.look(0, &text[..split]);
        printed += &host.look(100, &text[split..]);
        assert_eq!(printed, expected, "{split}");
    }
}

#[test]
fn bytes_that_are_no_text_stay_as_they_are_and_are_not_held_back() {
    let mut host = Fixture::new();
    let mut look = |millis, bytes: &[u8]| {
        let now = host.at(millis);
        host.lines.push(bytes, now, &mut host.output);
        host.lines.print_due(now, &mut host.output);
        std::mem::take(&mut host.output)
    };
    assert_eq!(look(0, b"a\xff\0\n"), b"[h] a\xff\0\n");
    assert_eq!(look(0, b"b\xff"), b"");
    assert_eq!(look(200, b""), b"[h] b\xff\n");
    // The first two bytes of a character that never comes.
    assert_eq!(look(300, b"\xe2\x82"), b"");
    assert_eq!(look(5000, b""), b"");
    host.lines.finish(&mut host.output);
    assert_eq!(host.output, b"[h] \xe2\x82\n");
}

#[test]
fn a_prompt_appears_after_the_pause_and_its_line_break_adds_no_line() {
    for line_break in ["\n", "\r\n"] {
        let mut host = Fixture::new();
        assert_eq!(host.look(0, "name: "), "");
        assert_eq!(host.look(200, ""), "[h] name: \n");
        assert_eq!(host.look(9000, ""), "");
        assert_eq!(host.look(9050, line_break), "");
        assert_eq!(host.look(9100, "\nnext\n"), "[h] \n[h] next\n");
    }

    // Its line break may be split as well.
    let mut host = Fixture::new();
    host.look(0, "name: ");
    assert_eq!(host.look(200, ""), "[h] name: \n");
    assert_eq!(host.look(300, "\r"), "");
    assert_eq!(host.look(600, ""), "");
    assert_eq!(host.look(700, "\nnext\n"), "[h] next\n");
}

#[test]
fn what_follows_a_part_that_was_printed_is_a_new_line() {
    let mut host = Fixture::new();
    host.look(0, b"50 \xe2\x82");
    // The incomplete character waits for its end.
    assert_eq!(host.look(200, ""), "[h] 50 \n");
    assert_eq!(host.look(1500, b"\xac more"), "");
    assert_eq!(host.look(1600, "\n"), "[h] \u{20ac} more\n");
}

#[test]
fn updates_without_a_pause_are_printed_every_second() {
    let mut host = Fixture::new();
    let mut printed = String::new();
    let mut last = 0;
    for update in 0..100 {
        let time = update * 50;
        let text = host.look(time, format!("\r{update}%"));
        if !text.is_empty() {
            assert!(time - last <= 1050, "{last} {time}");
            last = time;
        }
        printed += &text;
    }
    assert!(last >= 3950);
    printed += &host.end();
    let updates: String = (0..100).map(|update| format!("\r{update}%")).collect();
    assert_eq!(printed.replace("[h] ", "").replace('\n', ""), updates);
}

#[test]
fn a_long_line_is_printed_in_parts_of_a_mebibyte() {
    let line = "x".repeat(MAX_HELD * 2);
    for chunk in [line.len(), 32_000] {
        let mut host = Fixture::new();
        let mut printed = String::new();
        for part in line.as_bytes().chunks(chunk) {
            printed += &host.look(0, part);
            assert!(host.lines.held.len() < MAX_HELD);
        }
        printed += &host.look(0, "\nnext\n");
        let part = &line[..MAX_HELD];
        let expected = format!("[h] {part}\n[h] {part}\n[h] next\n");
        assert!(printed == expected, "{} bytes", printed.len());
    }
}

#[test]
fn without_a_prefix_only_the_text_is_printed() {
    let mut lines = LineBuffer::new(String::new(), Instant::now());
    let mut output = Vec::new();
    lines.push(b"par", Instant::now(), &mut output);
    lines.push(b"tial\n", Instant::now(), &mut output);
    assert_eq!(output, b"partial\n");
}
