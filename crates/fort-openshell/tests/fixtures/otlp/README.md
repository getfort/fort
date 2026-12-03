# OTLP fixtures (M06d, D8)

Copied unchanged from the M0 spike (`spike/fixtures/`, OpenShell v0.1.5, captured 2026-10-22;
see `spike/fixtures/README.md`).

- `c4r.pb`: the `ExportLogsServiceRequest` of the `c4r-*` capture (all nine `c4r-*.pb` files are
  byte-identical; this is `c4r-4002-middleware-denied-middleware_denied.pb`).
- `d3.pb`: `d3-4002-l7-mcp-denied-none.pb`.
- `h2.pb`: `h2-openshell.ocsf.gap.pb` (gap records under load, L-H2).
- `ocsf/*.json`: all 14 decoded records. The `misc-*` captures have no `.pb`; the tests rebuild
  their requests from the JSON.

The `.pb` files are prost re-encodings of the decoded requests, equal in content to the wire
bytes.
