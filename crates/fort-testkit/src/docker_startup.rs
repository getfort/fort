//! Raw fake bytes; no transport framing, redaction or lease factory is simulated.
use super::{DockerError, DockerOp, FakeDocker};
impl FakeDocker {
    pub(super) async fn read_startup(
        &self,
        id: &str,
    ) -> Result<fort_toolhost::container::StartupOutput, DockerError> {
        self.held(DockerOp::StartupOutput).await;
        self.record(DockerOp::StartupOutput, id, None)?;
        self.pause(DockerOp::StartupOutput).await;
        let s = self.lock();
        let mut out = Vec::with_capacity(65536);
        let mut err = Vec::with_capacity(65536);
        for (_, line) in s.logs.get(id).into_iter().flatten() {
            let dst = if line.stderr { &mut err } else { &mut out };
            if dst.len().saturating_add(line.line.len()) > 65536 {
                drop(fort_toolhost::SecretValue::new(out));
                drop(fort_toolhost::SecretValue::new(err));
                return Err(DockerError::Failed);
            }
            dst.extend_from_slice(line.line.as_bytes());
        }
        let out = fort_toolhost::SecretValue::new(out);
        let err = fort_toolhost::SecretValue::new(err);
        fort_toolhost::container::StartupOutput::try_from_parts(out.expose(), err.expose())
    }
}
