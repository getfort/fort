//! Tool log output, including per-chunk failed-startup confirmation.
use super::agent::within_idle;
use crate::client::{Conn, status_error};
use crate::output::{Printer, clean};
use crate::{CliError, Ctx, OutputFormat};
use fort_proto::v1::{
    GetToolLogsRequest, GetToolLogsResponse, get_tool_logs_response,
    tool_service_client::ToolServiceClient,
};
use tonic::transport::Channel;
fn client(ch: Channel) -> ToolServiceClient<Channel> {
    ToolServiceClient::new(ch)
}
/// `logs`: raw bytes as they arrive in table output; one NDJSON/YAML item per message else.
pub(super) async fn logs(
    conn: &mut Conn,
    msg: GetToolLogsRequest,
    p: &Printer,
    (format, quiet): (OutputFormat, bool),
    ctx: &Ctx,
) -> Result<(), CliError> {
    let follow = msg.follow;
    let selected = msg.failed_startup;
    let mut confirmed = false;
    let mut stream = conn
        .unary(
            msg,
            |ch, r| async move { client(ch).get_tool_logs(r).await },
        )
        .await?;
    while let Some(m) = within_idle(stream.message())
        .await?
        .map_err(|s| status_error(&s))?
    {
        if selected {
            if !matches!(&m.part, Some(get_tool_logs_response::Part::Chunk(_))) {
                continue;
            }
            if !m.failed_startup {
                return Err(CliError::Connect(
                    "server did not confirm failed-startup selection".into(),
                ));
            }
            confirmed = true;
        }
        display(&m, p, format, quiet, ctx)?;
    }
    // A followed stream ends only with the server or the connection (exit 7), like `agent watch`.
    if selected && !confirmed {
        return Err(CliError::Connect(
            "server did not confirm failed-startup selection".into(),
        ));
    }
    if follow {
        return Err(CliError::Connect("the log stream ended".to_owned()));
    }
    Ok(())
}
fn display(
    m: &GetToolLogsResponse,
    p: &Printer,
    format: OutputFormat,
    quiet: bool,
    ctx: &Ctx,
) -> Result<(), CliError> {
    if format != OutputFormat::Table {
        p.stream_item(m, |_| String::new())?;
    } else if let (false, Some(get_tool_logs_response::Part::Chunk(bytes))) = (quiet, &m.part) {
        let mut out = ctx
            .out
            .lock()
            .map_err(|_| CliError::Internal("output lock poisoned"))?;
        // On a terminal, control bytes are shown, not obeyed (OSC 52, title changes).
        let shown = if ctx.is_tty {
            clean(&String::from_utf8_lossy(bytes))
                .into_owned()
                .into_bytes()
        } else {
            bytes.clone()
        };
        out.write_all(&shown)
            .and_then(|()| out.flush())
            .map_err(|_| CliError::Internal("cannot write output"))?;
    }
    Ok(())
}
