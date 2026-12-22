//! A session's output: the ring of raw bytes addressed by seq (the absolute byte offset), the vt100 screen and
//! the OSC 133 marks found in the stream.

use super::marks::{self, At, Mark, Scanner};
use serde_json::{json, Value};
use std::collections::VecDeque;
use std::num::NonZeroU16;

/// Output kept for `pty.read`; the ring is trimmed back to this once it doubles.
const RING_BYTES: usize = 1 << 20;
const MAX_MARKS: usize = 1024;

#[derive(Default)]
pub struct Title(pub(super) String);

impl vt100::Callbacks for Title {
    fn set_window_title(&mut self, _: &mut vt100::Screen, title: &[u8]) {
        self.0 = String::from_utf8_lossy(title).into_owned();
    }
}

pub struct Exit {
    pub code: Option<i32>,
    pub signal: Option<String>,
}

pub struct Finished {
    pub from: u64,
    pub to: u64,
    pub exit_code: Option<i32>,
}

pub struct Output {
    buf: Vec<u8>,
    start: u64,
    pub(super) screen: vt100::Parser<Title>,
    scanner: Scanner,
    marks: VecDeque<At>,
    pub exit: Option<Exit>,
    pub eof: bool,
}

impl Output {
    pub fn new(rows: NonZeroU16, cols: NonZeroU16) -> Output {
        Output {
            buf: Vec::new(),
            start: 0,
            screen: vt100::Parser::new_with_callbacks(rows, cols, 0, Title::default()),
            scanner: Scanner::default(),
            marks: VecDeque::new(),
            exit: None,
            eof: false,
        }
    }

    pub fn end(&self) -> u64 {
        self.start + self.buf.len() as u64
    }

    /// Bytes `[from, to)` still held; `from` is raised to the oldest byte kept.
    pub fn slice(&self, from: u64, to: u64) -> (u64, &[u8]) {
        let from = from.clamp(self.start, self.end());
        let to = to.clamp(from, self.end());
        (from, &self.buf[(from - self.start) as usize..(to - self.start) as usize])
    }

    pub(super) fn push(&mut self, chunk: &[u8]) {
        let at = self.end();
        self.screen.process(chunk);
        for mark in self.scanner.feed(at, chunk) {
            if self.marks.len() == MAX_MARKS {
                self.marks.pop_front();
            }
            self.marks.push_back(mark);
        }
        self.buf.extend_from_slice(chunk);
        if self.buf.len() > 2 * RING_BYTES {
            let cut = self.buf.len() - RING_BYTES;
            self.buf.drain(..cut);
            self.start += cut as u64;
        }
    }

    pub fn alive(&self) -> bool {
        self.exit.is_none() && !self.eof
    }

    /// The shell printed a prompt (B is the last mark) and has not run anything since.
    pub fn at_prompt(&self) -> bool {
        self.alive() && self.marks.back().is_some_and(|m| m.mark == Mark::PromptEnd)
    }

    /// The first command ending at or after `from`: output runs from its C mark (else `from`) to its D mark.
    pub fn finished_since(&self, from: u64) -> Option<Finished> {
        let (d, exit_code) = self.marks.iter().find_map(|m| match m.mark {
            Mark::CommandEnd(code) if m.start >= from => Some((m.start, code)),
            _ => None,
        })?;
        let c = self.marks.iter().rev().find(|m| m.mark == Mark::CommandStart && m.start >= from && m.start < d);
        Some(Finished { from: c.map_or(from, |c| c.end), to: d, exit_code })
    }

    /// The last command that ended: its line as typed (between B and C, while still held) and its exit code.
    pub(super) fn last_command(&self) -> Value {
        let Some((i, exit_code)) = self.marks.iter().enumerate().rev().find_map(|(i, m)| match m.mark {
            Mark::CommandEnd(code) => Some((i, code)),
            _ => None,
        }) else {
            return Value::Null;
        };
        let before: Vec<&At> = self.marks.range(..i).rev().take_while(|m| !matches!(m.mark, Mark::CommandEnd(_))).collect();
        let c = before.iter().find(|m| m.mark == Mark::CommandStart);
        let b = c.and_then(|c| before.iter().find(|m| m.mark == Mark::PromptEnd && m.end <= c.start));
        let command = match (b, c) {
            (Some(b), Some(c)) if b.end >= self.start => Some(marks::plain(self.slice(b.end, c.start).1).trim().to_string()),
            _ => None,
        };
        json!({"command": command, "exit_code": exit_code})
    }
}
