//! A line filter for a command's stdout (`Cmd::keeping`): only the lines a check needs count
//! toward [`STDOUT_LIMIT`](super::STDOUT_LIMIT), so a busy host's long journal or socket list is
//! no failure. Nothing is silently cut: a line longer than the limit, or more kept lines than
//! it, is an error like any other oversized output.

/// Keeps the lines holding any needle, each with its newline (a last line gets one too).
pub(super) struct LineFilter {
    needles: Vec<Vec<u8>>,
    limit: usize,
    /// The line being read, up to `limit` bytes.
    partial: Vec<u8>,
    /// A line passed `limit` bytes, or the kept lines did.
    cut: bool,
}

impl LineFilter {
    pub(super) fn new(needles: &[String], limit: usize) -> Self {
        Self {
            needles: needles.iter().map(|n| n.as_bytes().to_vec()).collect(),
            limit,
            partial: Vec::new(),
            cut: false,
        }
    }

    /// Whether anything did not fit.
    pub(super) fn cut(&self) -> bool {
        self.cut
    }

    fn wanted(&self, line: &[u8]) -> bool {
        self.needles
            .iter()
            .any(|n| !n.is_empty() && line.windows(n.len()).any(|w| w == n.as_slice()))
    }

    fn keep(&mut self, line: &[u8], out: &mut Vec<u8>) {
        if self.cut || !self.wanted(line) {
            return;
        }
        if out.len().saturating_add(line.len()).saturating_add(1) > self.limit {
            self.cut = true;
            return;
        }
        out.extend_from_slice(line);
        out.push(b'\n');
    }

    /// Takes the next bytes of stdout, appending the lines they complete (that are wanted).
    pub(super) fn feed(&mut self, chunk: &[u8], out: &mut Vec<u8>) {
        for piece in chunk.split_inclusive(|b| *b == b'\n') {
            let (body, done) = match piece.split_last() {
                Some((b'\n', body)) => (body, true),
                _ => (piece, false),
            };
            if self.partial.len().saturating_add(body.len()) > self.limit {
                self.cut = true;
                self.partial.clear();
                continue;
            }
            self.partial.extend_from_slice(body);
            if done {
                let line = std::mem::take(&mut self.partial);
                self.keep(&line, out);
            }
        }
    }

    /// The end of stdout: a last line without a newline.
    pub(super) fn finish(&mut self, out: &mut Vec<u8>) {
        let line = std::mem::take(&mut self.partial);
        if !line.is_empty() {
            self.keep(&line, out);
        }
    }
}
