# SRE reference agent

The SRE reference agent, its ops tool server and policy repo (design/14).

- `policy/`: the policy repo the agent is deployed from (`fort init --example sre` writes it).
- `agent/`: the `sre-agent` image. `ops-tools/`: the `ops` tool server image.
- `fake-llm/`: a scripted Anthropic Messages server, for CI and demos only.
- `ci/policy/`: files that replace the ones of the same path in `policy/` when the example runs against the fakes (below).

## Run it on a host with the fake LLM and the fake cluster

This is the CI and demo setup of design/14 §3.4 and §3.5: a scripted model and an in-process fake cluster, with no real credentials. It needs a host where `fort up` has finished, and the `fort --context local` context that `fort up` wrote.

1. **Create the project first.** The provider and the secret need it.

   ```bash
   fort --context local project create sre --wait
   ```

2. **Build and pin the two images.** The digests in `policy/` are placeholders until the release pipeline (M20a) publishes the images, so a local run builds them. Docker must use the containerd image store (`{"features":{"containerd-snapshotter":true}}` in `/etc/docker/daemon.json`) so that a local image has a manifest digest. Give each image its example name, then use `<name>@<image id>` in step 7.

   ```bash
   docker build -t ghcr.io/spawningpool/fort-examples/sre-agent:local examples/sre/agent
   docker build -t ghcr.io/spawningpool/fort-examples/ops-tools:local examples/sre/ops-tools
   docker image inspect --format '{{.Id}}' ghcr.io/spawningpool/fort-examples/sre-agent:local   # sha256:<digest>
   ```

3. **Start the fake LLM on a private address** (an RFC 1918 address of this host that is not loopback, `docker0` or Fort's own).

   ```bash
   python3 examples/sre/fake-llm/fake_llm.py --host <ip> --port 8090 --script examples/sre/fake-llm/script.json
   ```

4. **Allow plain HTTP for it. This is a demo and CI setting for a private network only.** The fake LLM speaks HTTP, and Fort refuses a plain-HTTP provider unless `[providers] allow_insecure_http = true` is set in `/etc/fort/fortd.toml` (then restart `fortd`). **The default is `false` and stays `false`.** A real provider uses HTTPS and needs none of this.

5. **Register the stand-in provider.** The release `fort` has no `fake-anthropic` kind (the testkit profile of that name is for unit tests only). An `openai-compatible` provider does the job: `--key-env` and `--base-url-env` make Fort set `ANTHROPIC_API_KEY` and `ANTHROPIC_BASE_URL` for the agent, which is why the CI overlay sets neither.

   ```bash
   echo -n fake-key > /tmp/llm-key
   fort --context local provider add openai-compatible --name fake-anthropic --project sre \
     --base-url http://<ip>:8090 --auth bearer --api-key-file /tmp/llm-key \
     --key-env ANTHROPIC_API_KEY --base-url-env ANTHROPIC_BASE_URL --allowed-ip <ip>/32
   ```

6. **Store the fake cluster's token** (any value; the fake backend refuses calls without one).

   ```bash
   echo -n fake-token > /tmp/ops-fake-token
   fort --context local tool secret set sre/ops-fake-token --from-file /tmp/ops-fake-token
   ```

7. **Apply the policy with the CI overlay.** The overlay replaces whole files (no merge).

   ```bash
   cp -r examples/sre/policy /tmp/sre-policy && cp -r examples/sre/ci/policy/. /tmp/sre-policy/
   # In projects/sre/agents/sre-agent.yaml and projects/sre/tool-servers/ops.yaml, set `image:` to
   # ghcr.io/spawningpool/fort-examples/<sre-agent|ops-tools>@<the digest from step 2>.
   fort --context local policy validate /tmp/sre-policy --server   # --server also checks the provider's variables (POL-E0605)
   fort --context local apply /tmp/sre-policy
   ```

   Plain `fort policy validate` without `--server` cannot see the registered provider, so it does not find a clash between the policy and the provider's variables.

8. **Watch it work.** `fort --context local agent watch sre/sre-agent` shows the agent Running; `fort --context local approval list` shows the restart it asks about. See design/14 §3.4 for the rest of the demo (approving, the rollback, stop and release, and `fort ledger verify`).
