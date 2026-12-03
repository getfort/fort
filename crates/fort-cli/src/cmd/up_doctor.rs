//! The production [`DoctorHook`] for `fort up`'s S23. `up` runs on a blocking thread and the
//! doctor's connection to fortd needs the CLI's `Ctx` (not `Clone`), so the hook sends the record
//! to the async side of `run_up`, which connects the way `fort doctor` does, runs the checks on a
//! blocking task and replies with the report.

use fort_config::install_record::InstallRecord;
use tokio::sync::{mpsc, oneshot};

use crate::ops::doctor::{self, Ctx as DoctorCtx, Report, RunFlags};
use crate::ops::sys::HostSys;
use crate::ops::up::{DoctorHook, UpCtx, UpError};
use crate::{Ctx, GlobalArgs};

/// What to check: the record S24 is about to save, and the run's flags.
pub(crate) struct Ask {
    record: InstallRecord,
    flags: RunFlags,
}

/// One request: what to check, and where the report goes.
pub(crate) type Request = (Ask, oneshot::Sender<Result<Report, UpError>>);

/// The thread-side hook: forwards the record and waits for the report.
pub(crate) struct HostDoctor(pub(crate) mpsc::UnboundedSender<Request>);

impl DoctorHook for HostDoctor {
    fn check(
        &self,
        _ctx: &UpCtx<'_>,
        record: &InstallRecord,
        flags: RunFlags,
    ) -> Result<Report, UpError> {
        let gone = || UpError::Failed("the doctor checks could not be run".into());
        let (reply, wait) = oneshot::channel();
        let ask = Ask {
            record: record.clone(),
            flags,
        };
        self.0.send((ask, reply)).map_err(|_| gone())?;
        wait.blocking_recv().map_err(|_| gone())?
    }
}

/// The async side: the checks over `record`, connected as root over the admin socket (what
/// `fort doctor` does as root). `None` for `g` (a command that is not `up`) refuses.
pub(crate) async fn serve(g: Option<&GlobalArgs>, ctx: &Ctx, ask: Ask) -> Result<Report, UpError> {
    let Some(g) = g else {
        return Err(UpError::Failed(
            "the doctor checks are not available for this command".into(),
        ));
    };
    let layout = crate::ops::keys::Layout::new("/");
    let api = doctor::fortd::connect(g, ctx, true).await;
    let doctor::Opened { store, versions } = doctor::store::open(&layout).await;
    let rt = tokio::runtime::Handle::current();
    tokio::task::spawn_blocking(move || {
        doctor::run_with_record_flags(
            &DoctorCtx {
                sys: &HostSys,
                layout: &layout,
                rt,
                api: api.as_deref().map_err(Clone::clone),
                store: store.as_ref().map_err(Clone::clone),
                versions: &versions,
                deep: false,
            },
            ask.record,
            ask.flags,
        )
    })
    .await
    .map_err(|_| UpError::Failed("the doctor checks failed to finish".into()))
}
