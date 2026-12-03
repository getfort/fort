# M0 fixtures (OpenShell v0.1.5, captured 2026-10-22 on the arm64 Lima VM)

- `gateway-info/` — `GetGatewayInfo` ProtoJSON (operator principal).
- `http403/` — exact 403 bodies the sandbox sees: middleware deny with reason codes, invalid code (`middleware_failed`), L7 MCP tool not allowed.
- `ocsf/` — one real OCSF LogRecord per (class, firewall type, action, status) as the OTLP sink decoded it: `{event_name, attributes, resource, body}`.
- `otlp/` — the raw `ExportLogsServiceRequest` protobuf each `ocsf/` record arrived in (same basename). Note: these are prost re-encodings of the decoded request, byte-equivalent in content, not the literal wire bytes. Early dumps were named by an in-memory request counter that reset on sink restarts; of those only the `d3-*` .pb (captured before any restart) is trustworthy, and `misc-*` have none. Attribute *types* are not in the `ocsf/*.json` files from the first capture (JSON-looking strings were parsed); re-captured files (`c4r-*`, `h2-*`, after review round 1) carry `attribute_types`/`body_type` and a .pb that is guaranteed to be the request the record came in. All records of one capture arrived in one request, so the `c4r-*` .pb files are identical. The first capture's `c4-*` files were superseded by `c4r-*` and removed (they are on branch `m00-a-openshell-spike-full`).
- `extension-jwt/` — header + claims of real extension JWTs (middleware called by a supervisor and by the gateway; interceptor validate/audit sockets incl. SO_PEERCRED), the gateway's JWKS, openid-configuration and public.pem (post-rotation key, kid in the files). Signed tokens are bearer credentials and are not stored; tests mint their own with a test key in this shape.
- `interceptor/` — `validate` proposed_operation and `post_commit` committed_response ProtoJSON for the RPCs exercised in L-F3.

Feature tasks copy what they need into their own test directories; nothing here is product code.
