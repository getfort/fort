"""Offline deployment checks: no cloud credentials, root actions or real Fort needed."""

import contextlib
import base64
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import subprocess
import shutil
import sys
import types
import tempfile
import unittest
from unittest.mock import patch

SOURCE = Path(__file__).resolve().parents[1] / "shared/bootstrap.py"
spec = importlib.util.spec_from_file_location("bootstrap", SOURCE)
boot = importlib.util.module_from_spec(spec)
spec.loader.exec_module(boot)
# The OCI entry point imports the same module by name; keep one copy so its subclass is ours.
sys.modules.setdefault("bootstrap", boot)

MARKER = "NEVER-LOG-THIS-SECRET"


def config():
    return {
        "cloud": "gcp", "secret_id": "projects/p/secrets/fort",
        "secret_version": "1", "region": "us-central1",
        "fort": {
            "hostname": "fort.example.com", "environment_name": "Production",
            "fort_url": "https://builds.example.com/fort",
            "fort_sha256": hashlib.sha256(b"fort").hexdigest(),
            "fortd_url": "https://builds.example.com/fortd",
            "fortd_sha256": hashlib.sha256(b"fortd").hexdigest(),
            "oidc_issuer": "https://idp.example.com", "oidc_client_id": "device",
            "oidc_audience": "", "oidc_groups_claim": "groups",
            "console_oidc_client_id": "web", "step_up_client_id": "",
            "admin_group": "fort-admins", "admin_subject": "",
        },
    }


def binding(kind="group", value="fort-admins"):
    if kind == "userId":
        return {"role": "admin", "scope": "global", "subject": {"userId": value}}
    return {"role": "admin", "scope": "global", "subject": {
        kind: {"issuerName": "default", "name" if kind == "group" else "subject": value}
    }}


class FakeOps:
    """Everything a host does to the machine, faked; the secret fetch is a separate mixin."""

    def __init__(self, root):
        super().__init__(root)
        self.commands = []
        self.hostname = "fort-e2e-gcp.us-central1-a.c.example-project-123456.internal\n"
        self.hostnames_at_up = []
        self.bound = False
        self.bound_kind = "group"
        self.failure = None
        self.cert_bad = False
        self.fallback = False
        self.fetched = []
        self.owned = []
        self.payload = {"tls_certificate": "CERT", "tls_private_key": MARKER,
                        "console_oidc_client_secret": MARKER,
                        "step_up_client_secret": MARKER}

    def run(self, args, **kwargs):
        self.commands.append(list(map(str, args)))
        if args == ["hostname"]:
            return self.hostname
        if "up" in args:
            self.hostnames_at_up.append((self.root / "etc/hostname").read_text())
        if self.failure and self.failure in args:
            raise RuntimeError(MARKER)
        if args[:2] == ["ip", "-j"]:
            return json.dumps([{"dev": "eth0"}]) if "route" in args else json.dumps([
                {"addr_info": [{"family": "inet", "scope": "global", "local": "10.2.0.4"}]}])
        if "bindings" in args:
            b = binding("userId", "principal-123") if self.bound_kind == "userId" else binding()
            return json.dumps({"bindings": [b] if self.bound else []})
        if "principals" in args:
            return json.dumps({"principals": [{
                "id": "principal-123", "kind": "PRINCIPAL_KIND_USER",
                "oidcIssuer": "https://idp.example.com", "oidcSubject": "subject-123",
                "placeholder": True,
            }] if self.bound else []})
        if "bind" in args:
            self.bound = True
            self.bound_kind = "userId" if "--oidc" in args else "group"
        if "openssl" in args:
            if self.cert_bad:
                raise RuntimeError(MARKER)
            return "PUBLIC KEY"
        return ""

    def download(self, url, sha, path):
        self.fetched.append(url)
        path.write_bytes(b"binary")

    def own(self, path, mode):
        self.owned.append((path, mode))
        path.chmod(mode)

    def console(self, ip, hostname, cert):
        if self.fallback:
            raise RuntimeError("console not built")


class FakeSecret:
    def secret(self, cfg):
        return self.payload


class FakeHost(FakeSecret, FakeOps, boot.Host):
    pass


class BootstrapTests(unittest.TestCase):
    host_class = FakeHost
    cloud = "gcp"

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.host = self.host_class(Path(self.tmp.name))
        self.cfg = dict(config(), cloud=self.cloud)
        chown_patch = patch.object(boot.os, "fchown")
        self.chown = chown_patch.start()
        self.addCleanup(chown_patch.stop)

    def test_missing_or_empty_hostname_is_persisted_before_install(self):
        for empty in (None, "", " \n"):
            with self.subTest(existing=empty), tempfile.TemporaryDirectory() as root:
                host = self.host_class(Path(root))
                path = host.root / "etc/hostname"
                if empty is not None:
                    path.parent.mkdir()
                    path.write_text(empty)
                boot.install(self.cfg, host)
                expected = host.hostname.strip() + "\n"
                self.assertEqual(path.read_text(), expected)
                self.assertEqual(host.hostnames_at_up, [expected, expected])
                self.assertEqual(path.stat().st_mode & 0o777, 0o644)
                self.assertTrue(host.path("done").exists())
        self.assertTrue(all(call.args[1:] == (0, 0) for call in self.chown.call_args_list))
        self.assertEqual(self.chown.call_count, 3)

    def test_hostname_ownership_failure_prevents_install_and_completion(self):
        self.chown.side_effect = PermissionError("cannot set owner")
        with self.assertRaises(PermissionError):
            boot.install(self.cfg, self.host)
        self.assertFalse((self.host.root / "etc/hostname").exists())
        self.assertFalse(any("up" in c for c in self.host.commands))
        self.assertFalse(self.host.path("done").exists())

    def test_existing_hostname_is_preserved_without_kernel_lookup(self):
        path = self.host.root / "etc/hostname"
        path.parent.mkdir()
        path.write_text("existing-host\n")
        path.chmod(0o640)
        self.host.hostname = "invalid hostname"
        boot.install(self.cfg, self.host)
        self.assertEqual(path.read_text(), "existing-host\n")
        self.assertEqual(path.stat().st_mode & 0o777, 0o640)
        self.assertNotIn(["hostname"], self.host.commands)
        self.chown.assert_not_called()

    def test_invalid_kernel_hostname_prevents_install_and_completion(self):
        for value in ("", "\n", "-host", "host-", "host..internal", "host_name",
                      "host name", "host\nother", "a" * 64, ".host", "host.",
                      ".".join(["a" * 63] * 4), "höst"):
            with self.subTest(hostname=value), tempfile.TemporaryDirectory() as root:
                host = self.host_class(Path(root))
                host.hostname = value
                with self.assertRaises(RuntimeError):
                    boot.install(self.cfg, host)
                self.assertFalse(any("up" in c for c in host.commands))
                self.assertFalse(host.path("base-installed").exists())
                self.assertFalse(host.path("done").exists())
                self.assertFalse((host.root / "etc/hostname").exists())

    def test_rbac_010_bootstrap_binding_issuer_qualified(self):
        """// contract: RBAC-010"""
        boot.install(self.cfg, self.host)
        binds = [c for c in self.host.commands if "bind" in c]
        self.assertEqual(len(binds), 1)
        self.assertIn("default/fort-admins", binds[0])
        self.assertIn("--group", binds[0])
        self.assertTrue(self.host.path("done").exists())

    def test_subject_binding_uses_immutable_subject(self):
        self.cfg["fort"].update(admin_group="", admin_subject="subject-123")
        self.assertEqual(boot.admin_identity(self.cfg["fort"]),
                         ("--oidc", "default/subject-123", "oidc", "subject-123"))
        boot.install(self.cfg, self.host)
        self.assertTrue(self.host.path("admin-bound").exists())
        self.assertTrue(self.host.path("done").exists())
        self.assertIn("default/subject-123", next(c for c in self.host.commands if "bind" in c))
        self.assertTrue(any("principals" in c for c in self.host.commands))
        self.assertFalse(boot.has_binding([binding("userId", "other")], "userId", "principal-123"))
        self.assertTrue(boot.has_binding([binding("userId", "principal-123")], "userId", "principal-123"))

    def test_subject_resolution_requires_exact_issuer_subject_and_enabled_user(self):
        p = {"id": "principal-123", "kind": "PRINCIPAL_KIND_USER",
             "oidcIssuer": "https://idp.example.com", "oidcSubject": "subject-123"}
        resolve = lambda rows: boot.principal_id(rows, "https://idp.example.com", "subject-123")
        self.assertEqual(resolve([p]), "principal-123")
        for key, value in [("oidcIssuer", "https://other.example.com"), ("oidcSubject", "other"),
                           ("kind", "PRINCIPAL_KIND_SERVICE_ACCOUNT"), ("disabled", True)]:
            self.assertIsNone(resolve([dict(p, **{key: value})]))
        self.assertIsNone(resolve([p, p]))

    def test_wrong_issuer_scope_role_or_stale_binding_is_rejected(self):
        for key, value in [("scope", "project:p"), ("role", "viewer"), ("stale", True)]:
            b = binding()
            b[key] = value
            self.assertFalse(boot.has_binding([b], "group", "fort-admins"))
        b = binding()
        b["subject"]["group"]["issuerName"] = "other"
        self.assertFalse(boot.has_binding([b], "group", "fort-admins"))

    def test_binding_failure_never_completes(self):
        self.host.failure = "bind"
        with self.assertRaises(Exception):
            boot.install(self.cfg, self.host)
        self.assertFalse(self.host.path("admin-bound").exists())
        self.assertFalse(self.host.path("done").exists())

    def test_retry_after_binding_needs_no_bootstrap_token(self):
        self.host.failure = "doctor"
        with self.assertRaises(Exception):
            boot.install(self.cfg, self.host)
        self.assertTrue(self.host.path("admin-bound").exists())
        self.host.failure = "bindings"  # the token could have expired by now
        boot.install(self.cfg, self.host)
        self.assertEqual(sum("bind" in c for c in self.host.commands), 1)
        self.assertTrue(self.host.path("done").exists())
        before = len(self.host.commands)
        boot.install(self.cfg, self.host)
        self.assertEqual(len(self.host.commands), before)

    def test_changed_configuration_does_not_reuse_markers(self):
        boot.install(self.cfg, self.host)
        self.cfg["fort"]["admin_group"] = "another-group"
        with self.assertRaises(Exception):
            boot.install(self.cfg, self.host)

    def test_sec_001_secret_files_private(self):
        """// contract: SEC-001"""
        previous = os.umask(0o077)
        try:
            boot.install(self.cfg, self.host)
        finally:
            os.umask(previous)
        for name in ("tls.key", "console.secret", "device.secret"):
            p = self.host.etc / name
            self.assertEqual(p.stat().st_mode & 0o777, 0o600)
            self.assertEqual(p.read_text(), MARKER)
        self.assertEqual((self.host.etc / "tls.pem").stat().st_mode & 0o777, 0o644)
        self.assertEqual(self.host.work.stat().st_mode & 0o777, 0o700)
        self.assertEqual(self.host.etc.stat().st_mode & 0o777, 0o700)
        self.assertIn((self.host.etc, 0o700), self.host.owned)

    def test_con_006_remote_console_requires_tls(self):
        """// contract: CON-006"""
        self.host.payload.pop("tls_private_key")
        with self.assertRaises(Exception):
            boot.install(self.cfg, self.host)
        self.assertFalse(self.host.path("done").exists())
        self.assertFalse(any("--console" in c for c in self.host.commands))

    def test_bad_tls_or_missing_console_assets_never_complete(self):
        self.host.cert_bad = True
        with self.assertRaises(Exception):
            boot.install(self.cfg, self.host)
        self.assertFalse(self.host.path("done").exists())
        self.host.cert_bad = False
        self.host.fallback = True
        with self.assertRaises(Exception):
            boot.install(self.cfg, self.host)
        self.assertFalse(self.host.path("done").exists())

    def test_console_configuration_and_loopback_api(self):
        boot.install(self.cfg, self.host)
        calls = [c for c in self.host.commands if "up" in c]
        self.assertIn("--no-console", calls[0])
        final = calls[-1]
        for expected in ("127.0.0.1", "10.2.0.4:7451", "https://fort.example.com:7451",
                         "--console-tls-cert", "--console-tls-key", "--console-oidc-client-id",
                         "--step-up-client-secret-file"):
            self.assertIn(expected, final)
        self.assertNotIn("--override-check", final)
        self.assertNotIn("--firewall", final)

    def test_auth_009_bootstrap_token_not_in_logs(self):
        """// contract: AUTH-009"""
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            boot.install(self.cfg, self.host)
        self.assertNotIn(MARKER, out.getvalue())
        self.assertNotIn(MARKER, json.dumps(self.host.commands))
        self.assertFalse(any("--token" in arg for c in self.host.commands for arg in c))

    def test_sec_002_no_secret_values_in_metadata_state_or_logs(self):
        """// contract: SEC-002"""
        cfg_path = self.host.path("config.json")
        cfg_path.parent.mkdir(parents=True)
        cfg_path.write_text(json.dumps(self.cfg))
        out = io.StringIO()
        with patch.object(boot, "Host", return_value=self.host), \
                patch.object(self.host, "secret", side_effect=RuntimeError(MARKER)), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            self.assertEqual(boot.main(cfg_path), 1)
        self.assertNotIn(MARKER, out.getvalue())
        self.assertNotIn(MARKER, cfg_path.read_text())
        self.assertFalse(self.host.path("done").exists())

    def test_arc_006_operator_configured_downloads(self):
        """// contract: ARC-006"""
        boot.install(self.cfg, self.host)
        self.assertEqual(self.host.fetched, [self.cfg["fort"]["fort_url"],
                                            self.cfg["fort"]["fortd_url"]])
        for url in ("http://example.com/fort", "https://user:pass@example.com/a",
                    "https://example.com/a?token=secret", "https://example.com/a#fragment"):
            with self.assertRaises(Exception):
                boot.validate_url(url)

    def test_hash_mismatch_and_oversized_download_never_install(self):
        h = boot.Host(Path(self.tmp.name))
        response = io.BytesIO(b"tampered")
        with patch.object(boot, "open_url", return_value=response):
            with self.assertRaises(Exception):
                h.download("https://example.com/fort", "0" * 64, h.path("download"))
        self.assertFalse(h.path("download").exists())
        with patch.object(boot, "MAX_BINARY", 2), \
                patch.object(boot, "open_url", return_value=io.BytesIO(b"huge")):
            with self.assertRaises(Exception):
                h.download("https://example.com/fort", "0" * 64, h.path("download"))
        self.assertFalse(h.path("download").exists())

    def test_https_redirects_are_refused(self):
        with self.assertRaises(Exception):
            boot.NoRedirect().redirect_request(None, None, 302, "redirect", {}, "http://bad/a")

    def test_failed_subprocess_payload_is_redacted(self):
        with patch.object(boot.subprocess, "run", return_value=subprocess.CompletedProcess(
                ["fake"], 1, stdout=MARKER, stderr=MARKER)):
            with self.assertRaises(Exception) as e:
                boot.Host(Path(self.tmp.name)).run(["fake"])
        self.assertNotIn(MARKER, str(e.exception))

    def test_real_tls_wrong_hostname_and_key_are_refused(self):
        # contract: CON-006; exercise real OpenSSL rather than the fake command adapter.
        root = Path(self.tmp.name)
        key, cert = root / "key.pem", root / "cert.pem"
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                        "-keyout", str(key), "-out", str(cert), "-days", "2",
                        "-subj", "/CN=fort.example.com", "-addext",
                        "subjectAltName=DNS:fort.example.com"], capture_output=True, check=True)
        host = boot.Host(root)
        secret = {"tls_certificate": cert.read_text(), "tls_private_key": key.read_text()}
        native_run = host.run
        def openssl_run(args):
            return native_run([shutil.which("openssl")] + args[1:])
        with patch.object(host, "own", side_effect=lambda p, m: p.chmod(m)), \
                patch.object(host, "run", side_effect=openssl_run):
            boot.write_secrets(host, secret, "fort.example.com")
            with self.assertRaises(Exception):
                boot.write_secrets(host, secret, "another.example.com")
            other_key = root / "other-key.pem"
            subprocess.run(["openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt",
                            "rsa_keygen_bits:2048", "-out", str(other_key)],
                           capture_output=True, check=True)
            secret["tls_private_key"] = other_key.read_text()
            with self.assertRaises(Exception):
                boot.write_secrets(host, secret, "fort.example.com")
            secret["tls_private_key"] = "not a key"
            with self.assertRaises(Exception):
                boot.write_secrets(host, secret, "fort.example.com")

    def test_aws_fetch_is_pinned_to_configured_secret_version(self):
        client = types.SimpleNamespace(get_secret_value=lambda **kwargs: (
            self.assertEqual(kwargs, {"SecretId": "arn:secret", "VersionId": "version"})
            or {"SecretString": json.dumps({"tls_private_key": MARKER})}))
        boto = types.SimpleNamespace(client=lambda *args, **kwargs: client)
        cfg = dict(self.cfg, cloud="aws", secret_id="arn:secret", secret_version="version")
        with patch.dict(sys.modules, {"boto3": boto, "botocore": types.ModuleType("botocore"),
                        "botocore.config": types.SimpleNamespace(Config=lambda **kw: kw)}):
            self.assertEqual(boot.Host(Path(self.tmp.name)).secret(cfg), {"tls_private_key": MARKER})

    def test_gcp_fetch_uses_metadata_identity_and_exact_secret_version(self):
        token = io.BytesIO(json.dumps({"access_token": MARKER}).encode())
        payload = base64.b64encode(json.dumps({"tls_private_key": MARKER}).encode()).decode()
        result = io.BytesIO(json.dumps({"payload": {"data": payload}}).encode())
        with patch.object(boot, "open_url", side_effect=[token, result]) as opener:
            got = boot.Host(Path(self.tmp.name)).secret(self.cfg)
        self.assertEqual(got, {"tls_private_key": MARKER})
        req1, req2 = [call.args[0] for call in opener.call_args_list]
        self.assertEqual(req1.get_header("Metadata-flavor"), "Google")
        self.assertEqual(req2.full_url,
                         "https://secretmanager.googleapis.com/v1/projects/p/secrets/fort/versions/1:access")
        self.assertEqual(req2.get_header("Authorization"), "Bearer " + MARKER)

    def test_rendered_shell_is_valid_and_config_is_data(self):
        import base64
        template = (SOURCE.parent / "bootstrap.sh.tftpl").read_text()
        script = template.replace("${config_b64}", base64.b64encode(json.dumps(self.cfg).encode()).decode())
        script = script.replace("${python_b64}", base64.b64encode(SOURCE.read_bytes()).decode())
        script = script.replace("${docker_version}", "5:29.9.2-1~ubuntu.24.04~noble")
        script = script.replace("${entrypoint}", "bootstrap.py").replace("${extra_packages}", "").replace("${preamble}", "")
        script = script.replace("${extra_files_block}", "")
        result = subprocess.run(["bash", "-n"], input=script, text=True, capture_output=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn(MARKER, script)


if __name__ == "__main__":
    unittest.main()
