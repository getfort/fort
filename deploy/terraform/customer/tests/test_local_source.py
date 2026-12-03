"""Local mode (M25e), statically: what the Terraform modules may declare, what the rendered
boot script carries and whether it fits EC2's user-data limit."""

import base64
import gzip
import hashlib
import json
import re
import subprocess
import unittest
from pathlib import Path

import test_bootstrap as tb

ROOT = Path(__file__).resolve().parents[1]
SHARED = ROOT / "shared"
HELPERS = ("cloud_publish.py", "local_bootstrap.py")
# A secret version, a generated password or a data source that reads a value would put the
# credential (or a value) in state; local mode must only ever create the empty secret.
FORBIDDEN = re.compile(r'\b(resource|data|ephemeral)\s+"(aws_secretsmanager_secret_version|'
                       r'aws_secretsmanager_random_password|google_secret_manager_secret_version'
                       r'\w*|google_secret_manager_regional_secret_version\w*|random_password|'
                       r'random_string)"')


def tf_json(value):
    """Terraform's jsonencode: sorted keys, no spaces."""
    if isinstance(value, dict):
        return "{" + ",".join(json.dumps(k) + ":" + tf_json(value[k]) for k in sorted(value)) + "}"
    return json.dumps(value)


def render(cfg, helpers=HELPERS, entrypoint="local_bootstrap.py", shift=None):
    """The shared module's template, rendered as Terraform renders it. `shift` prefixes each
    helper with newlines, moving where its base64 falls."""
    shift = shift or {}
    files = {n: base64.b64encode(b"\n" * shift.get(n, 0) + (SHARED / n).read_bytes()).decode()
             for n in helpers}
    extra = "".join(f"\nprintf '%s' '{c}' | base64 -d > /var/lib/fort-onboarding/{n}"
                    f"\nchmod 0700 /var/lib/fort-onboarding/{n}" for n, c in sorted(files.items()))
    script = (SHARED / "bootstrap.sh.tftpl").read_text()
    for key, value in (("config_b64", base64.b64encode(tf_json(cfg).encode()).decode()),
                       ("python_b64", base64.b64encode(tb.SOURCE.read_bytes()).decode()),
                       ("docker_version", "5:29.9.2-1~ubuntu.24.04~noble"),
                       ("extra_files_block", extra), ("entrypoint", entrypoint),
                       ("extra_packages", ""), ("preamble", "")):
        script = script.replace("${" + key + "}", value)
    return script


def hexes(seed, length):
    return "".join(hashlib.sha256(f"{seed}{i}".encode()).hexdigest() for i in range(8))[:length]


class Source(unittest.TestCase):
    # contract: SEC-002
    def test_sec_002_no_cloud_password_in_state_metadata_logs_outputs(self):
        sources = [p for d in ("aws", "gcp", "shared") for p in (ROOT / d).rglob("*.tf")]
        self.assertGreater(len(sources), 8)
        for path in sources:
            with self.subTest(path=path.relative_to(ROOT)):
                self.assertIsNone(FORBIDDEN.search(path.read_text()))
                self.assertNotIn("secret_string", path.read_text())
        self.assertTrue(FORBIDDEN.search('resource "aws_secretsmanager_secret_version" "x" {'))
        self.assertTrue(FORBIDDEN.search('data  "google_secret_manager_secret_version_access" "x"'))
        self.assertTrue(FORBIDDEN.search('resource "random_password" "x" {'))
        cfg = json.loads(json.dumps(tb.config()))
        self.assertNotIn("temporary_password", render(cfg))

    # contract: RBAC-010
    def test_rbac_010_oidc_template_binding_unchanged(self):
        # OIDC mode: bootstrap.py runs as the entry point with no helper, byte for byte as the
        # AWS module rendered it before M25e (the same hash the aws local tests pin).
        cfg = {"cloud": "aws", "region": "us-east-1",
               "secret_id": "arn:aws:secretsmanager:us-east-1:123456789012:secret:fort-abcdef",
               "secret_version": "12345678-1234-1234-1234-123456789012",
               "fort": dict(tb.config()["fort"], fort_sha256="a" * 64, fortd_sha256="b" * 64,
                            oidc_client_id="fort", console_oidc_client_id="",
                            fort_url="https://builds.example.com/fort",
                            fortd_url="https://builds.example.com/fortd")}
        script = render(cfg, helpers=(), entrypoint="bootstrap.py")
        self.assertEqual(hashlib.sha256(script.encode()).hexdigest(),
                         "069371918957e26ccdf49d30d1082aed1780af884918775665318759c82f9226")
        self.assertTrue(callable(tb.boot.bind_admin) and callable(tb.boot.install))

    def test_aws_local_user_data_fits_with_longest_inputs(self):
        # The longest accepted name, hostname, environment and username; 500-character artifact
        # URLs and a 512-character bootstrap secret name (AWS's maximum), all incompressible.
        cfg = {"auth_mode": "local", "cloud": "aws", "region": "ap-southeast-2",
               "secret_id": "arn:aws:secretsmanager:ap-southeast-2:123456789012:secret:" +
               hexes("secret", 512), "secret_version": hexes("version", 64),
               "local": {"admin_username": "a" + hexes("user", 62), "output_secret_cloud": "aws",
                         "output_secret": "arn:aws:secretsmanager:ap-southeast-2:123456789012:"
                                          "secret:a234567890123456789012-z-local-admin-AbCdEf"},
               "fort": {"hostname": ".".join(hexes(f"host{i}", 62) for i in range(4)),
                        "environment_name": hexes("environment", 64),
                        "fort_url": "https://" + hexes("fort", 492), "fort_sha256": hexes("a", 64),
                        "fortd_url": "https://" + hexes("fortd", 491),
                        "fortd_sha256": hexes("b", 64)}}
        script = render(cfg)
        # Where a helper's base64 falls moves its size by a few hundred bytes, so every shift
        # is measured: a small later edit cannot cross the limit unnoticed. Terraform's gzip
        # measured up to 2% larger than Python's on the same script.
        sent = max(len(gzip.compress(render(cfg, shift={HELPERS[0]: i, HELPERS[1]: j}).encode(),
                                     compresslevel=6)) for i in range(3) for j in range(3))
        self.assertLessEqual(sent * 1.02, 16384, f"compressed user data is up to {sent} bytes")
        self.assertIn("python3 /var/lib/fort-onboarding/local_bootstrap.py", script)
        result = subprocess.run(["bash", "-n"], input=script, text=True, capture_output=True)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_helpers_need_no_boto3_until_aws_publishes(self):
        for name in HELPERS:
            text = (SHARED / name).read_text()
            self.assertIsNone(re.search(r"^(import|from) (boto3|botocore)", text, re.M), name)


if __name__ == "__main__":
    unittest.main()
