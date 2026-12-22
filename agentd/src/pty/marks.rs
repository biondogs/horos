//! OSC 133 shell-integration marks (A prompt start, B prompt end, C command start, D;<exit> command end), found
//! across chunk boundaries, and the plain-text filter `pty.run` applies to command output.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mark {
    PromptStart,
    PromptEnd,
    CommandStart,
    CommandEnd(Option<i32>),
}

/// A mark at absolute stream offsets: `start` is its ESC, `end` is one past its terminator.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct At {
    pub mark: Mark,
    pub start: u64,
    pub end: u64,
}

const PREFIX: &[u8] = b"\x1b]133;";
/// Longest mark body considered; anything longer is not one of ours.
const MAX_BODY: usize = 32;

enum Body {
    /// Body length and terminator length (BEL or ESC \).
    Done(usize, usize),
    Incomplete,
    Malformed,
}

fn body(buf: &[u8]) -> Body {
    for (i, b) in buf.iter().enumerate().take(MAX_BODY) {
        match b {
            0x07 => return Body::Done(i, 1),
            0x1b => {
                return match buf.get(i + 1) {
                    Some(b'\\') => Body::Done(i, 2),
                    Some(_) => Body::Malformed,
                    None => Body::Incomplete,
                }
            }
            _ => {}
        }
    }
    if buf.len() < MAX_BODY {
        Body::Incomplete
    } else {
        Body::Malformed
    }
}

fn parse(body: &[u8]) -> Option<Mark> {
    let text = std::str::from_utf8(body).ok()?;
    let mut fields = text.split(';');
    match fields.next()? {
        "A" => Some(Mark::PromptStart),
        "B" => Some(Mark::PromptEnd),
        "C" => Some(Mark::CommandStart),
        "D" => Some(Mark::CommandEnd(fields.next().and_then(|f| f.parse().ok()))),
        _ => None,
    }
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

/// Keeps at most one unterminated candidate between chunks.
#[derive(Default)]
pub struct Scanner {
    pending: Vec<u8>,
    pending_at: u64,
}

impl Scanner {
    /// `chunk` starts at absolute offset `at`.
    pub fn feed(&mut self, at: u64, chunk: &[u8]) -> Vec<At> {
        let (base, buf) = if self.pending.is_empty() {
            (at, chunk.to_vec())
        } else {
            let mut joined = std::mem::take(&mut self.pending);
            joined.extend_from_slice(chunk);
            (self.pending_at, joined)
        };
        let mut found = Vec::new();
        let mut i = 0;
        while let Some(p) = find(&buf[i..], PREFIX) {
            let start = i + p;
            let from = start + PREFIX.len();
            match body(&buf[from..]) {
                Body::Done(n, term) => {
                    if let Some(mark) = parse(&buf[from..from + n]) {
                        found.push(At { mark, start: base + start as u64, end: base + (from + n + term) as u64 });
                    }
                    i = from + n + term;
                }
                Body::Malformed => i = from,
                Body::Incomplete => return self.keep(found, &buf, start, base),
            }
        }
        // A chunk may end inside the prefix itself.
        let tail = buf.len().saturating_sub(PREFIX.len() - 1).max(i);
        match (tail..buf.len()).find(|&k| PREFIX.starts_with(&buf[k..])) {
            Some(k) => self.keep(found, &buf, k, base),
            None => found,
        }
    }

    fn keep(&mut self, found: Vec<At>, buf: &[u8], from: usize, base: u64) -> Vec<At> {
        self.pending = buf[from..].to_vec();
        self.pending_at = base + from as u64;
        found
    }
}

/// Terminal output as plain text: escape sequences removed, CR and BS overwrite within the line as a terminal
/// would (so zsh's PROMPT_SP marker, `%` + spaces + CR, vanishes), a trailing blank partial line dropped.
pub fn plain(bytes: &[u8]) -> String {
    let mut kept = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            0x1b => i = skip_escape(bytes, i + 1),
            c @ (b'\n' | b'\t' | b'\r' | 0x08) => {
                kept.push(c);
                i += 1;
            }
            c if c < 0x20 || c == 0x7f => i += 1,
            c => {
                kept.push(c);
                i += 1;
            }
        }
    }
    let (mut out, mut line, mut col) = (String::new(), Vec::new(), 0usize);
    for ch in String::from_utf8_lossy(&kept).chars() {
        match ch {
            '\n' => {
                out.extend(line.drain(..));
                out.push('\n');
                col = 0;
            }
            '\r' => col = 0,
            '\u{8}' => col = col.saturating_sub(1),
            c if col < line.len() => {
                line[col] = c;
                col += 1;
            }
            c => {
                line.push(c);
                col += 1;
            }
        }
    }
    out.push_str(line.into_iter().collect::<String>().trim_end());
    out
}

/// Index after the escape sequence whose introducer follows the ESC at `i - 1`.
fn skip_escape(bytes: &[u8], i: usize) -> usize {
    let string_end = |from: usize| {
        let mut k = from;
        while k < bytes.len() {
            match bytes[k] {
                0x07 => return k + 1,
                0x1b if bytes.get(k + 1) == Some(&b'\\') => return k + 2,
                _ => k += 1,
            }
        }
        k
    };
    match bytes.get(i) {
        Some(b'[') => {
            let mut k = i + 1;
            while k < bytes.len() && !(0x40..=0x7e).contains(&bytes[k]) {
                k += 1;
            }
            (k + 1).min(bytes.len())
        }
        Some(b']' | b'P' | b'X' | b'^' | b'_') => string_end(i + 1),
        Some(0x20..=0x2f) => (i + 2).min(bytes.len()),
        Some(_) => i + 1,
        None => i,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn marks_are_found_across_chunk_boundaries_with_offsets() {
        let stream = b"$ \x1b]133;B\x07ls\r\n\x1b]133;C\x07out\x1b]133;D;127\x1b\\\x1b]133;A\x07";
        let whole = Scanner::default().feed(0, stream);
        let marks: Vec<Mark> = whole.iter().map(|a| a.mark).collect();
        let expected = [Mark::PromptEnd, Mark::CommandStart, Mark::CommandEnd(Some(127)), Mark::PromptStart];
        assert_eq!(marks, expected);
        assert_eq!((whole[0].start, whole[0].end), (2, 10));
        for split in 1..stream.len() {
            let mut s = Scanner::default();
            let mut got = s.feed(100, &stream[..split]);
            got.extend(s.feed(100 + split as u64, &stream[split..]));
            let shifted: Vec<At> = whole.iter().map(|a| At { start: a.start + 100, end: a.end + 100, ..*a }).collect();
            assert_eq!(got, shifted, "split at {split}");
        }
    }

    #[test]
    fn foreign_or_malformed_osc_is_not_a_mark() {
        let found = Scanner::default().feed(0, b"\x1b]133;Z\x07\x1b]133;D;x\x07\x1b]0;title\x07\x1b]133;Cxx\x1bq");
        assert_eq!(found, vec![At { mark: Mark::CommandEnd(None), start: 8, end: 18 }]);
    }

    #[test]
    fn plain_strips_csi_osc_and_carriage_returns() {
        let raw = b"\x1b[1;31mred\x1b[0m\r\n\x1b]0;t\x07tab\there\x1b(B\x08!\r\n";
        assert_eq!(plain(raw), "red\ntab\ther!\n");
        assert_eq!(plain(b"12345\rab\n"), "ab345\n", "CR overwrites, it does not erase");
        let prompt_sp = b"from-zshrc\r\n\x1b[1m\x1b[7m%\x1b[27m\x1b[1m\x1b[0m          \r \r";
        assert_eq!(plain(prompt_sp), "from-zshrc\n", "zsh's PROMPT_SP marker is not output");
    }
}
