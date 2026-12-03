"""The shared bootstrap contract suite, run again for OCI with the OCI secret fetch in place."""

import base64
import contextlib
import gzip
import hashlib
import io
import json
import subprocess
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

import test_bootstrap as tb

SHARED = Path(__file__).resolve().parents[1] / "shared"
sys.path.insert(0, str(SHARED))
import oci_bootstrap  # noqa: E402


PREAMBLE = "\nfor _ in $(seq 1 120); do curl --fail --silent --max-time 5 --proto '=https' -o /dev/null https://download.docker.com/linux/ubuntu/gpg && break; sleep 5; done"


def filler(seed, length):
    """Incompressible text of exactly `length` characters (hex of SHA-512 chains)."""
    out, i = "", 0
    while len(out) < length:
        out += hashlib.sha512(f"{seed}{i}".encode()).hexdigest()
        i += 1
    return out[:length]


class OciFakeHost(tb.FakeOps, oci_bootstrap.OciHost):
    """The machine faked as in the other clouds; the secret fetch is the real OCI host's."""


class OciBootstrapContracts(tb.BootstrapTests):
    host_class = OciFakeHost
    cloud = "oci"

    def setUp(self):
        super().setUp()
        fetch = patch.object(oci_bootstrap.oci_secret, "fetch_secret_bundle",
                             side_effect=lambda cfg, **kw: self.host.payload)
        self.fetch = fetch.start()
        self.addCleanup(fetch.stop)

    # The AWS and GCP fetches are not the OCI host's; their own tests cover them.
    test_aws_fetch_is_pinned_to_configured_secret_version = None
    test_gcp_fetch_uses_metadata_identity_and_exact_secret_version = None

    def test_oci_install_reads_the_secret_through_the_oci_fetch(self):
        # contract: SEC-001
        tb.boot.install(self.cfg, self.host)
        self.assertEqual(self.fetch.call_count, 1)
        self.assertEqual(self.fetch.call_args.args[0]["cloud"], "oci")
        self.assertTrue(self.host.path("done").exists())

    def test_oci_does_not_replace_other_clouds_fetch(self):
        # contract: ARC-007
        with patch.object(tb.boot.Host, "secret", return_value={"k": "v"}) as base:
            host = oci_bootstrap.OciHost(Path(self.tmp.name))
            self.assertEqual(host.secret(dict(self.cfg, cloud="gcp")), {"k": "v"})
        self.assertEqual(base.call_count, 1)
        self.assertEqual(self.fetch.call_count, 0)


    def test_oci_authorisation_stop_names_the_group_and_policy_on_stderr(self):
        # contract: SEC-002
        cfg_path = self.host.path("config.json")
        cfg_path.parent.mkdir(parents=True, exist_ok=True)
        cfg_path.write_text(json.dumps(dict(self.cfg, oci_dynamic_group="fort-instance",
                                            oci_policy="fort-bootstrap-secret")))
        error = oci_bootstrap.oci_secret.OciError(
            "authorisation", "not authorised to read the bootstrap secret after ten minutes; check "
            "the dynamic group fort-instance and the policy fort-bootstrap-secret")
        self.fetch.side_effect = error
        err = io.StringIO()
        with patch.object(tb.boot, "Host", return_value=self.host), \
                contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(err):
            self.assertEqual(tb.boot.main(cfg_path), 1)
        text = err.getvalue()
        self.assertIn("authorisation", text)
        self.assertIn("fort-instance", text)
        self.assertIn("fort-bootstrap-secret", text)
        self.assertNotIn(tb.MARKER, text)
        self.assertFalse(self.host.path("done").exists())


class MetadataBudget(unittest.TestCase):
    def test_the_oci_boot_script_fits_the_metadata_limit_with_headroom(self):
        # contract: ARC-007
        template = (SHARED / "bootstrap.sh.tftpl").read_text()
        files = {name: base64.b64encode((SHARED / name).read_bytes()).decode()
                 for name in ("oci_secret.py", "oci_bootstrap.py")}
        extra = "".join(
            f"\nprintf '%s' '{c}' | base64 -d > /var/lib/fort-onboarding/{n}"
            f"\nchmod 0700 /var/lib/fort-onboarding/{n}" for n, c in files.items())
        fort = dict(tb.config()["fort"], environment_name=filler("env", 64),
                    hostname=".".join(filler(f"h{i}", 60) for i in range(4)),
                    fort_url="https://" + filler("fort", 500), fortd_url="https://" + filler("fortd", 500),
                    oidc_issuer="https://" + filler("iss", 500))
        for key in ("oidc_client_id", "oidc_audience", "oidc_groups_claim", "console_oidc_client_id",
                    "step_up_client_id", "admin_group"):
            fort[key] = filler(key, 256)
        cfg = dict(tb.config(), cloud="oci", oci_dynamic_group="fort-instance",
                   oci_policy="fort-bootstrap-secret", fort=fort)
        script = template.replace("${config_b64}", base64.b64encode(json.dumps(cfg).encode()).decode())
        script = script.replace("${python_b64}", base64.b64encode(tb.SOURCE.read_bytes()).decode())
        script = script.replace("${docker_version}", "5:29.9.2-1~ubuntu.24.04~noble")
        script = script.replace("${extra_files_block}", extra).replace("${entrypoint}", "oci_bootstrap.py")
        script = script.replace("${extra_packages}", " iptables-persistent")
        sent = len(base64.b64encode(gzip.compress(script.encode())))
        # Four SSH keys at their bound ride in the same metadata, 768 characters each.
        keys = 4 * 768 + 3 + len("ssh_authorized_keys") + len("user_data")
        self.assertLess(sent + keys, 28000, f"metadata would be {sent + keys} bytes")
        # The script alone is over the limit uncompressed, so compression cannot be dropped unnoticed.
        self.assertGreater(len(script), 32000)
        result = subprocess.run(["bash", "-n"], input=script, text=True, capture_output=True)
        self.assertEqual(result.returncode, 0, result.stderr)


if __name__ == "__main__":
    unittest.main()
