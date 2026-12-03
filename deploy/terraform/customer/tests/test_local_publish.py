"""Local mode (M25e): the real publisher against fake AWS and Google secret stores. No network,
cloud account or boto3 is needed; every request body is captured in a private directory."""

import base64
import contextlib
import io
import json
import os
import sys
import types
import unittest
import urllib.error
import uuid
from pathlib import Path
from unittest.mock import patch
from urllib.parse import urlsplit

import test_bootstrap as tb
import test_local_bootstrap as tl
from test_local_source import FORBIDDEN, ROOT, render
from test_local_bootstrap import cp, lb

TOKEN = "METADATA-ACCESS-TOKEN-NEVER-LOG"
ARN = "arn:aws:secretsmanager:us-central1:123456789012:secret:fort-local-admin-AbCdEf"


class Capture:
    """Each request body goes to a 0600 file in a 0700 directory, never anywhere else."""

    def __init__(self, folder):
        self.folder, self.count = folder / "bodies", 0
        self.folder.mkdir(mode=0o700)

    def keep(self, body):
        self.count += 1
        path = self.folder / str(self.count)
        path.touch(mode=0o600)
        path.write_bytes(body if isinstance(body, bytes) else body.encode())

    def texts(self):
        return [p.read_text() for p in sorted(self.folder.iterdir())]


class FakeGoogle:
    """The metadata server and Secret Manager's addVersion; any other host is refused."""

    def __init__(self, capture):
        self.capture, self.requests, self.versions = capture, [], []
        self.status, self.lose_response, self.answer = None, False, None

    def __call__(self, request):
        host = urlsplit(request.full_url).hostname
        self.requests.append((host, request.full_url, request.get_method()))
        if host == "169.254.169.254":
            return io.BytesIO(json.dumps({"access_token": TOKEN}).encode())
        if host != "secretmanager.googleapis.com":
            raise AssertionError("refused host " + str(host))
        self.capture.keep(request.data)
        if self.status:
            raise urllib.error.HTTPError(request.full_url, self.status, "denied", {},
                                         io.BytesIO(request.data + TOKEN.encode()))
        self.versions.append(json.loads(request.data)["payload"]["data"])
        if self.lose_response:
            self.lose_response = False
            raise TimeoutError("response lost")
        name = self.answer or "projects/123/secrets/fort-local-admin/versions/%d" % len(
            self.versions)
        return io.BytesIO(json.dumps({"name": name}).encode())


class AwsError(Exception):
    def __init__(self, code):
        super().__init__(code + " " + TOKEN)
        self.response = {"Error": {"Code": code, "Message": TOKEN}}


class FakeSecretsManager:
    """Only PutSecretValue exists: any read or listing call fails the test."""

    def __init__(self, capture):
        self.capture, self.calls, self.versions, self.clients = capture, [], {}, []
        self.error, self.lose_response, self.answer = None, False, None

    def put_secret_value(self, **kwargs):
        self.calls.append(kwargs["ClientRequestToken"])
        self.capture.keep(kwargs["SecretString"])
        if self.error or kwargs["SecretId"] != ARN:
            raise AwsError(self.error or "ResourceNotFoundException")
        self.versions.setdefault(kwargs["ClientRequestToken"], kwargs["SecretString"])
        if self.lose_response:
            self.lose_response = False
            raise TimeoutError("response lost")
        return {"ARN": ARN, "VersionId": self.answer or kwargs["ClientRequestToken"]}

    def modules(self):
        def client(service, **kwargs):
            self.clients.append((service, kwargs["region_name"]))
            return self
        return {"boto3": types.SimpleNamespace(client=client),
                "botocore": types.ModuleType("botocore"),
                "botocore.config": types.SimpleNamespace(Config=lambda **kw: kw)}


class PublishCase(tl.LocalCase):
    def setUp(self):
        super().setUp()
        self.capture = Capture(tl.tempfile_dir(self))
        self.google, self.aws = FakeGoogle(self.capture), FakeSecretsManager(self.capture)
        opener = patch.object(tb.boot, "open_url", side_effect=self.google)
        opener.start()
        self.addCleanup(opener.stop)
        modules = patch.dict(sys.modules, self.aws.modules())
        modules.start()
        self.addCleanup(modules.stop)

    def use(self, cloud):
        self.cfg, self.host = tl.local_config(cloud), tl.LocalFakeHost(tl.tempfile_dir(self))
        self.capture = self.google.capture = self.aws.capture = Capture(tl.tempfile_dir(self))

    def run_install(self):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                lb.install_local(self.cfg, self.host, cp.Publisher())
            finally:
                self.logs = out.getvalue() + err.getvalue()

    def published(self):
        return [json.loads(t) for t in self.capture.texts()] if self.cfg["cloud"] == "aws" else [
            json.loads(base64.b64decode(json.loads(t)["payload"]["data"]))
            for t in self.capture.texts()]

    def stays_pending(self, why):
        with self.assertRaises(cp.PublishError):
            self.run_install()
        self.assertEqual(self.record()["state"], "staged")
        self.assertIn("credential publication (" + why + ")", self.host.stage)
        self.assertEqual([a["state"] for a in self.host.fort.accounts.values()],
                         ["delivery_pending"])
        self.assertFalse(self.host.fort.sign_in(tl.PASSWORD))
        self.assertFalse(any("finalize" in c for c in self.host.commands))
        self.assertTrue(self.handoff().exists())


class Publication(PublishCase):
    # contract: AUTH-015
    def test_auth_015_cloud_secret_publication_private(self):
        for cloud in ("aws", "gcp"):
            with self.subTest(cloud=cloud):
                self.use(cloud)
                self.run_install()
                body = self.published()[-1]
                self.assertEqual(body, {"username": "admin", "temporary_password": tl.PASSWORD,
                                        "expires_at": body["expires_at"],
                                        "console_url": "https://fort.example.com:7451"})
                self.assertEqual(self.capture.folder.stat().st_mode & 0o777, 0o700)
                self.assertTrue(all(p.stat().st_mode & 0o777 == 0o600
                                    for p in self.capture.folder.iterdir()))
                elsewhere = [json.dumps(self.host.commands), self.logs, json.dumps(self.cfg),
                             json.dumps(dict(os.environ)), json.dumps(self.google.requests),
                             json.dumps(self.record()), render(self.cfg)]
                self.assertFalse(any(tl.PASSWORD in text for text in elsewhere))
                self.assertFalse(self.handoff().exists())
        # The secret is created empty: no module declares a version or a generated password.
        self.assertFalse(any(FORBIDDEN.search(p.read_text()) for p in ROOT.rglob("*.tf")))

    # contract: ARC-006
    def test_arc_006_cloud_adapter_no_phone_home(self):
        self.use("gcp")
        self.run_install()
        self.assertEqual(self.google.requests, [
            ("169.254.169.254", "http://169.254.169.254/computeMetadata/v1/instance/"
             "service-accounts/default/token", "GET"),
            ("secretmanager.googleapis.com", "https://secretmanager.googleapis.com/v1/"
             "projects/p/secrets/fort-local-admin:addVersion", "POST")])
        self.use("aws")
        self.run_install()
        self.assertEqual(self.aws.clients, [("secretsmanager", "us-central1")])
        self.assertEqual(len(self.aws.calls), 1)
        self.assertEqual(len(self.google.requests), 2, "AWS makes no other request")
        for cfg in (dict(self.cfg, cloud="oci"), dict(self.cfg, cloud="gcp")):
            with self.assertRaises(cp.PublishError):  # an unknown cloud, or a secret elsewhere
                cp.Publisher().publish(cfg, "{}", 1, "01JD" + "0" * 22)
        self.assertEqual(len(self.google.requests), 2)

    # contract: SEC-002
    def test_sec_002_no_cloud_password_in_state_metadata_logs_outputs(self):
        self.use("gcp")
        self.google.status = 403  # the denial's body carries the credential and the token
        cfg_path = self.host.path("config.json")
        cfg_path.parent.mkdir(parents=True, exist_ok=True)
        cfg_path.write_text(json.dumps(self.cfg))
        err, real_main = io.StringIO(), tb.boot.main
        # lb.main hands its host and install to bootstrap.main; the patches undo that after.
        with patch.object(lb, "LocalHost", return_value=self.host), \
                patch.object(tb.boot, "main", lambda: real_main(cfg_path)), \
                patch.object(tb.boot, "Host"), patch.object(tb.boot, "install"), \
                contextlib.redirect_stdout(err), contextlib.redirect_stderr(err):
            self.assertEqual(lb.main(), 1)
        self.assertIn("Fort bootstrap failed during credential publication (access denied)",
                      err.getvalue())
        for text in (err.getvalue(), cfg_path.read_text(), json.dumps(self.record()),
                     json.dumps(self.host.commands)):
            self.assertNotIn(tl.PASSWORD, text)
            self.assertNotIn(TOKEN, text)
        self.google.status = None
        self.run_install()
        self.assertNotIn(tl.PASSWORD, self.logs)
        self.assertNotIn(TOKEN, self.logs)

    # contract: OPS-019
    def test_aws_local_denied_publication_stays_pending(self):
        self.use("aws")
        self.cfg["local"]["output_secret"] = ARN.replace("us-central1", "us-east-1")
        self.stays_pending("wrong output secret")
        self.assertEqual(self.aws.clients, [], "a secret in another region is never called")
        self.use("aws")
        self.aws.error = "AccessDeniedException"
        self.stays_pending("access denied")
        self.aws.error = "ResourceNotFoundException"
        self.stays_pending("output secret not found")
        self.aws.error = None
        self.run_install()
        self.assertEqual(self.record()["state"], "complete")

    # contract: OPS-019
    def test_gcp_local_denied_publication_stays_pending(self):
        self.use("gcp")
        self.google.status = 403
        self.stays_pending("access denied")
        self.google.status = 404
        self.stays_pending("output secret not found")
        self.google.status = None
        self.run_install()
        self.assertEqual(self.record()["state"], "complete")
        self.assertEqual(len(self.google.versions), 1)

    # contract: OPS-019
    def test_aws_uncertain_retry_repeats_the_token_and_adds_no_version(self):
        self.use("aws")
        self.aws.lose_response = True
        self.stays_pending("the write was not confirmed")
        self.run_install()
        self.assertEqual(self.record()["state"], "complete")
        self.assertEqual(len(set(self.aws.calls)), 1)
        self.assertEqual(len(self.aws.calls), 2)
        self.assertEqual(len(self.aws.versions), 1)
        pid = self.record()["principal_id"]
        self.assertEqual(self.aws.calls[0], str(uuid.uuid5(cp.NAMESPACE,
                                                           "fort-local-admin:" + pid + ":1")))

    # contract: OPS-019
    def test_gcp_uncertain_retry_duplicates_only_the_same_credential(self):
        self.use("gcp")
        self.google.lose_response = True
        self.stays_pending("the write was not confirmed")
        self.run_install()
        self.assertEqual(self.record()["state"], "complete")
        self.assertEqual(len(self.google.versions), 2)
        self.assertEqual(len(set(self.google.versions)), 1, "one single-use credential")
        self.assertEqual(len(self.host.fort.accounts), 1)

    # contract: OPS-019
    def test_unconfirmed_answers_never_advance(self):
        self.use("aws")
        self.aws.answer = "another-version"
        self.stays_pending("the write was not confirmed")
        self.use("gcp")
        self.google.answer = "projects/123/secrets/another-secret/versions/1"
        self.stays_pending("the write was not confirmed")
        self.google.answer = None
        with patch.object(self.host.fort, "finalize", return_value=(0, "activated?\n")):
            with self.assertRaises(RuntimeError):
                self.run_install()
        self.assertEqual(self.record()["state"], "published")
        self.assertFalse(self.host.path("done").exists())

    def test_request_token_is_stable_per_principal_and_epoch(self):
        pid = "01JD" + "0" * 22
        self.assertEqual(cp.request_token(pid, 1), cp.request_token(pid, 1))
        self.assertNotEqual(cp.request_token(pid, 1), cp.request_token(pid, 2))
        self.assertEqual(str(cp.NAMESPACE), "5c0a8f3e-2b7d-4e61-9a4f-0d3c6b1e7f25")
        self.assertTrue(32 <= len(cp.request_token(pid, 1)) <= 64)


class Configuration(tl.LocalCase):
    def test_refuses_a_half_oidc_or_malformed_local_configuration(self):
        for change in ({"auth_mode": "oidc"}, {"fort": dict(self.cfg["fort"], admin_group="x")},
                       {"local": dict(self.cfg["local"], admin_username="Admin")},
                       {"local": dict(self.cfg["local"], output_secret_cloud="aws")}):
            with self.subTest(change=sorted(change)):
                host = tl.LocalFakeHost(tl.tempfile_dir(self))
                self.cfg = dict(tl.local_config(), **change)
                with self.assertRaises(RuntimeError):
                    self.install(host)
                self.assertEqual(host.commands, [])

    def test_only_the_reset_command_is_kept_from_fort_output(self):
        stderr = ("error: token=" + tb.MARKER + "\nrun `sudo fort admin local reset " +
                  "01JD" + "0" * 22 + "` as root")
        self.assertEqual(lb.reset_hint(stderr),
                         "; as root run `sudo fort admin local reset 01JD" + "0" * 22 + "`")
        self.assertEqual(lb.reset_hint(tb.MARKER), "")
        host = lb.LocalHost(tl.tempfile_dir(self))
        host.stage = "console installation"
        with self.assertRaises(RuntimeError) as caught:
            host.up(["sh", "-c", "printf '%s' \"$0\" >&2; exit 1", stderr])
        self.assertTrue(host.stage.endswith("reset 01JD" + "0" * 22 + "`"))
        self.assertNotIn(tb.MARKER, host.stage + str(caught.exception))



if __name__ == "__main__":
    unittest.main()
