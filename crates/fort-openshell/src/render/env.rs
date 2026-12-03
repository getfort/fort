//! `/etc/fort/openshell-gateway.env` (design/11 §3.8.2): telemetry off (OPS-002) and the OCSF
//! collector's bearer, percent-encoded as OTEL header values are (M0 L-H1).

use super::GatewayInputs;

pub(super) fn render(i: &GatewayInputs) -> String {
    format!(
        "# Managed by `fort up`. Mode 0600 root:root (read by systemd only).\n\
         OPENSHELL_TELEMETRY_ENABLED=false\n\
         OTEL_EXPORTER_OTLP_LOGS_HEADERS=authorization=Bearer%20{}\n\
         OTEL_EXPORTER_OTLP_LOGS_TIMEOUT=5000\n",
        i.otlp_token.expose()
    )
}
