# Enforcement suite fixtures (M18b)

The policy bundles are layers: `fixtures.rs` copies `policy/` and then each later layer over it,
and fills `${IMAGE_AGENT}`, `${IMAGE_TOOL}`, `${IMAGE_DRIVER}` and `${FAKE_IP}` (an unknown
placeholder is an error). The bundles the suite applies:

- `policy/`: project `e2e`, the agents `drv`, `prov`, `cc` and `cctel`, the tool server `echo`;
- `policy/` + `policy-v2/`: one egress entry added to `prov` (a network change, applied in place);
- `policy/` + `policy-v2/` + `policy-badpin/`: a tool server pinned to a digest no registry has;
- `policy/` + `policy-v2/` + `policy-vtx/`: the Vertex agent `vtx` (PRV-008, applied last).

`images/` holds the agent and tool-server images' sources; their Dockerfiles are in
`tests/e2e/enforcement/images/<name>/`, whose one-line `context` file names this directory (M18a's context redirect), so staging builds them with
these directories as the build context. `driver/` holds the suite's driver scripts (sent inline).
