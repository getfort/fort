//! `fort ledger accept-heads` (SEC-007, SPA-474): after a suspected ledger rollback, the operator
//! accepts the ledger as it is. fortd commits a signed `ledger_heads_accepted` entry, covers it
//! with a checkpoint, then saves the current heads and clears the warning. Admin socket only.

use fort_proto::v1::{AcceptHeadsRequest, AcceptHeadsResponse};

use super::client;
use crate::client::Conn;
use crate::output::Printer;
use crate::{CliError, GlobalArgs};

/// The refusal when the command is run over TLS, before any connection is made.
pub(crate) fn needs_the_socket(g: &GlobalArgs) -> Result<(), CliError> {
    if g.socket {
        return Ok(());
    }
    Err(CliError::Usage(
        "`fort ledger accept-heads` runs on the admin socket only: run it on the Fort host as root \
         or as a member of the `fort` group, with --socket"
            .to_owned(),
    ))
}

/// What the command prints.
pub(crate) fn render(r: &AcceptHeadsResponse) -> String {
    format!(
        "accepted the ledger as it is: {} stream head(s) saved at epoch {}, recorded as system \
         entry {}\nthe rollback warning is cleared; run `fort doctor` to confirm",
        r.streams, r.epoch, r.entry_seq
    )
}

pub(crate) async fn run(conn: &mut Conn, p: &Printer) -> Result<(), CliError> {
    let got = conn
        .unary(AcceptHeadsRequest {}, |ch, r| async move {
            client(ch).accept_heads(r).await
        })
        .await?;
    p.line_or(&render(&got), &got)
}
