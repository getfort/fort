//! Retain only bounded redacted tail records. No raw input is ever pushed here.
use crate::container::LogLine;
use std::collections::VecDeque;
const LINE: usize = 16 * 1024;
const TEXT: usize = 60 * 1024;
const CUT: &str = "…[truncated]";
pub(crate) struct Rendered {
    pub lines: Vec<LogLine>,
    pub truncated: bool,
    pub empty: bool,
}
/// Per-line state: empty, touched, or touched and capped.
#[derive(Clone, Copy, PartialEq, Eq)]
enum LineState {
    Empty,
    Open,
    Cut,
}
pub(crate) struct Sink {
    lines: VecDeque<LogLine>,
    line: String,
    stderr: bool,
    line_state: LineState,
    truncated: bool,
    bytes: usize,
    seen: bool,
}
impl Sink {
    pub fn new() -> Self {
        Self {
            lines: VecDeque::new(),
            line: String::new(),
            stderr: false,
            line_state: LineState::Empty,
            truncated: false,
            bytes: 0,
            seen: false,
        }
    }
    pub fn stream(&mut self, stderr: bool) {
        self.finish_line();
        self.stderr = stderr;
    }
    pub fn push(&mut self, unit: &str) {
        self.seen = true;
        if !unit.contains('\n') {
            self.touch_line();
            if self.line_state == LineState::Cut {
                return;
            }
            if self.line.len() + unit.len() > LINE - CUT.len() {
                self.line.push_str(CUT);
                self.line_state = LineState::Cut;
                self.truncated = true;
                return;
            }
        }
        for ch in unit.chars() {
            self.touch_line();
            if ch == '\n' {
                self.finish_line();
            } else if self.line_state != LineState::Cut {
                if self.line.len() + ch.len_utf8() > LINE - CUT.len() {
                    self.line.push_str(CUT);
                    self.line_state = LineState::Cut;
                    self.truncated = true;
                } else {
                    self.line.push(ch);
                }
            }
        }
    }
    fn touch_line(&mut self) {
        if self.line_state == LineState::Empty {
            self.line_state = LineState::Open;
        }
    }
    fn finish_line(&mut self) {
        if self.line_state == LineState::Empty {
            return;
        }
        let line = std::mem::take(&mut self.line);
        self.line_state = LineState::Empty;
        self.bytes += line.len() + 9;
        self.lines.push_back(LogLine {
            stderr: self.stderr,
            line,
        });
        while self.lines.len() > 99 || self.bytes > TEXT {
            if let Some(l) = self.lines.pop_front() {
                self.bytes = self.bytes.saturating_sub(l.line.len() + 9);
                self.truncated = true;
            } else {
                break;
            }
        }
    }
    pub fn finish(mut self) -> Rendered {
        self.finish_line();
        Rendered {
            lines: self.lines.into_iter().collect(),
            truncated: self.truncated,
            empty: !self.seen,
        }
    }
}
