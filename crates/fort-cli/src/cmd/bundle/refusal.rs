//! A refused apply's diagnostics (SPA-615): when the server refuses a bundle with
//! `BUNDLE_INVALID`, `fort apply` prints the diagnostics it carries (code, file, line, message)
//! as `fort policy validate` does, before the refusal itself.

use fort_proto::v1::ErrorCode;
use fort_warden_policy::BundleSource as Src;
use tonic::Status;

use crate::client::{error_detail, status_error};
use crate::cmd::policy::print_refusal;
use crate::{CliError, Ctx};

/// Where and how a refusal's diagnostics are shown.
pub(super) struct Shown<'a> {
    pub(super) ctx: &'a Ctx,
    /// The bundle that was sent, for the source lines and its hash.
    pub(super) src: &'a Src,
    /// `-o json` or `-o yaml`: `policy validate`'s JSON document on stdout (JSON is also valid
    /// YAML, so a YAML reader takes it as it is). A table: the annotated form on stderr. With
    /// `-q`: only the error diagnostics, in the annotated form on stderr, whatever the format.
    pub(super) json: bool,
    pub(super) quiet: bool,
}

impl Shown<'_> {
    /// The server's refusal as the error to return. A `BUNDLE_INVALID` with diagnostics prints
    /// them first; failing to print never hides the refusal.
    pub(super) fn error(&self, refused: &Status) -> CliError {
        if let Some(d) = error_detail(refused)
            && d.code == i32::from(ErrorCode::BundleInvalid)
            && !d.diagnostics.is_empty()
        {
            let form = (self.json && !self.quiet, self.quiet);
            let _ = print_refusal(
                (&self.ctx.out, &self.ctx.err),
                &d.diagnostics,
                self.src,
                form,
            );
        }
        status_error(refused)
    }
}
