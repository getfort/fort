//! [`OpHold`]: one call of a [`FakeDocker`](crate::docker::FakeDocker) operation, held until the
//! test releases it, so a test can change a row while that call is in flight (SPA-462). Unlike
//! `delay`, which only sleeps, the test learns the call began (`entered`) and chooses when it
//! goes on (`release`).

use tokio::sync::Notify;

/// A one-shot hold, armed by `FakeDocker::hold(op)` for the next call of `op`.
#[derive(Debug, Default)]
pub struct OpHold {
    entered: Notify,
    release: Notify,
}

impl OpHold {
    /// Returns once the held call has begun.
    pub async fn entered(&self) {
        self.entered.notified().await;
    }

    /// Lets the held call go on (before or after it began).
    pub fn release(&self) {
        self.release.notify_one();
    }

    /// The held call's side: says it began, then waits for `release`. Other fakes (a secret
    /// store's `reveal`) hold their calls with it too.
    pub async fn wait(&self) {
        self.entered.notify_one();
        self.release.notified().await;
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::time::Duration;

    use fort_toolhost::container::Docker;

    use crate::docker::{DockerOp, FakeDocker};

    #[tokio::test]
    async fn op_hold_holds_one_call() {
        let docker = FakeDocker::new();
        let hold = docker.hold(DockerOp::InspectContainer);
        let task = tokio::spawn({
            let d = docker.clone();
            async move { d.inspect_container("x").await }
        });
        hold.entered().await;
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(!task.is_finished(), "the first call waits for release");
        assert!(docker.calls_of(DockerOp::InspectContainer).is_empty());
        // A second call is not held.
        assert_eq!(docker.inspect_container("y").await.unwrap(), None);
        hold.release();
        assert_eq!(task.await.unwrap().unwrap(), None);
        assert_eq!(docker.calls_of(DockerOp::InspectContainer).len(), 2);
    }
}
