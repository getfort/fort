//! A test-only observation decorator, using the existing Docker trait.
use ::bollard::models::{ContainerCreateBody, NetworkCreateRequest};
use async_trait::async_trait;
use fort_testkit::docker::FakeDocker;
use fort_toolhost::container::*;
use std::time::Duration;
pub struct Observation {
    pub docker: FakeDocker,
    pub no_ip: bool,
    pub bad_labels: bool,
}
#[async_trait]
impl Docker for Observation {
    async fn ping(&self) -> Result<(), DockerError> {
        self.docker.ping().await
    }
    async fn inspect_network(&self, n: &str) -> Result<Option<NetworkInfo>, DockerError> {
        self.docker.inspect_network(n).await
    }
    async fn create_network(&self, r: &NetworkCreateRequest) -> Result<(), DockerError> {
        self.docker.create_network(r).await
    }
    async fn inspect_image(&self, r: &str) -> Result<Option<ImageInfo>, DockerError> {
        self.docker.inspect_image(r).await
    }
    async fn pull_image(
        &self,
        r: &str,
        a: Option<&RegistryCredentials>,
    ) -> Result<(), DockerError> {
        self.docker.pull_image(r, a).await
    }
    async fn remove_image(&self, id: &str) -> Result<(), DockerError> {
        self.docker.remove_image(id).await
    }
    async fn create_container(
        &self,
        n: &str,
        b: &ContainerCreateBody,
    ) -> Result<String, DockerError> {
        self.docker.create_container(n, b).await
    }
    async fn start_container(&self, id: &str) -> Result<(), DockerError> {
        self.docker.start_container(id).await
    }
    async fn stop_container(&self, id: &str, g: Duration) -> Result<(), DockerError> {
        self.docker.stop_container(id, g).await
    }
    async fn remove_container(&self, id: &str) -> Result<(), DockerError> {
        self.docker.remove_container(id).await
    }
    async fn inspect_container(&self, id: &str) -> Result<Option<ContainerInfo>, DockerError> {
        let mut info = self.docker.inspect_container(id).await?;
        if let Some(i) = &mut info
            && !i.running
        {
            if self.no_ip {
                i.ip = None;
            }
            if self.bad_labels {
                i.labels.insert("fort.io/project".into(), "foreign".into());
            }
        }
        Ok(info)
    }
    async fn list_containers(&self, l: &str) -> Result<Vec<ContainerInfo>, DockerError> {
        self.docker.list_containers(l).await
    }
    async fn events(&self, l: &str) -> Result<DockerStream<ContainerEvent>, DockerError> {
        self.docker.events(l).await
    }
    async fn logs(&self, id: &str, q: LogsQuery) -> Result<DockerStream<LogLine>, DockerError> {
        self.docker.logs(id, q).await
    }
    async fn startup_output(&self, id: &str) -> Result<StartupOutput, DockerError> {
        self.docker.startup_output(id).await
    }
}
