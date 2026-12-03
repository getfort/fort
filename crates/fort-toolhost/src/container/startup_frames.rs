//! Docker multiplex framing only; Hyper handles all HTTP framing.
use super::{DockerError, StartupOutput};
use zeroize::Zeroizing;
pub(super) struct MuxDecoder {
    header: [u8; 8],
    used: usize,
    remaining: usize,
    stderr: bool,
    frames: usize,
    stdout: Zeroizing<Vec<u8>>,
    err: Zeroizing<Vec<u8>>,
}
impl MuxDecoder {
    pub(super) fn new() -> Self {
        Self {
            header: [0; 8],
            used: 0,
            remaining: 0,
            stderr: false,
            frames: 0,
            stdout: Zeroizing::new(Vec::with_capacity(65536)),
            err: Zeroizing::new(Vec::with_capacity(65536)),
        }
    }
    pub(super) fn push(&mut self, mut bytes: &[u8]) -> Result<(), DockerError> {
        while !bytes.is_empty() {
            if self.remaining == 0 {
                let n = (8 - self.used).min(bytes.len());
                let part = bytes.get(..n).ok_or(DockerError::Failed)?;
                for (dst, src) in self.header.iter_mut().skip(self.used).zip(part) {
                    *dst = *src;
                }
                self.used += n;
                bytes = bytes.get(n..).ok_or(DockerError::Failed)?;
                if self.used < 8 {
                    continue;
                }
                self.begin_frame()?;
            } else {
                let n = self.remaining.min(bytes.len());
                let target = if self.stderr {
                    &mut self.err
                } else {
                    &mut self.stdout
                };
                target.extend_from_slice(bytes.get(..n).ok_or(DockerError::Failed)?);
                self.remaining -= n;
                bytes = bytes.get(n..).ok_or(DockerError::Failed)?;
            }
        }
        Ok(())
    }
    fn begin_frame(&mut self) -> Result<(), DockerError> {
        let [
            tag,
            reserved_a,
            reserved_b,
            reserved_c,
            len_a,
            len_b,
            len_c,
            len_d,
        ] = self.header;
        if !matches!(tag, 1 | 2)
            || [reserved_a, reserved_b, reserved_c] != [0; 3]
            || self.frames >= 1024
        {
            return Err(DockerError::Failed);
        }
        let n = usize::try_from(u32::from_be_bytes([len_a, len_b, len_c, len_d]))
            .map_err(|_| DockerError::Failed)?;
        self.stderr = tag == 2;
        let len = if self.stderr {
            self.err.len()
        } else {
            self.stdout.len()
        };
        if n > 65536_usize.saturating_sub(len) {
            return Err(DockerError::Failed);
        }
        self.remaining = n;
        self.used = 0;
        self.frames += 1;
        Ok(())
    }
    pub(super) fn finish(self) -> Result<StartupOutput, DockerError> {
        if self.used != 0 || self.remaining != 0 {
            return Err(DockerError::Failed);
        }
        StartupOutput::try_from_parts(&self.stdout, &self.err)
    }
}
#[cfg(test)]
#[path = "startup_frames/tests.rs"]
mod tests;
