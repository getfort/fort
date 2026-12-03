"""OCI instance-principal secret fetch (M15g): the documented sign-in sequence against fakes.

No network and no cloud: the metadata service, the federation endpoint and the Vault are
fakes; `openssl` is the real command, used for keys, fingerprints and signatures, so the
signatures are checked for real.
"""

import base64
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
import urllib.error

SHARED = Path(__file__).resolve().parents[1] / "shared"
sys.path.insert(0, str(SHARED))
spec = importlib.util.spec_from_file_location("oci_secret", SHARED / "oci_secret.py")
oci = importlib.util.module_from_spec(spec)
spec.loader.exec_module(oci)

MARKER = "NEVER-LOG-THIS-SECRET"
TENANCY = "ocid1.tenancy.oc1..aaaaaaaatenancy"
SECRET_OCID = "ocid1.vaultsecret.oc1.us-phoenix-1.amaaaaaasecret"
PAYLOAD = {"tls_certificate": "CERT", "tls_private_key": MARKER}


def sh(*args, stdin=None):
    return subprocess.run(args, input=stdin, capture_output=True, check=True).stdout


def b64url(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def jwt(claims):
    return ".".join([b64url(b'{"alg":"RS256"}'), b64url(json.dumps(claims).encode()), "sig"])


def verify(pub_pem, signing_string, signature_b64, workdir):
    pub = Path(workdir) / "pub.pem"
    sig = Path(workdir) / "sig.bin"
    pub.write_bytes(pub_pem)
    sig.write_bytes(base64.b64decode(signature_b64))
    done = subprocess.run(
        ["openssl", "dgst", "-sha256", "-verify", str(pub), "-signature", str(sig)],
        input=signing_string.encode(), capture_output=True)
    return done.returncode == 0


def parse_auth(header):
    """`Signature version="1",keyId="...",...` as a dict."""
    assert header.startswith("Signature ")
    out = {}
    for part in header[len("Signature "):].split('",'):
        key, _, value = part.partition('="')
        out[key] = value.rstrip('"')
    return out


class Cloud:
    """The three services the fetch talks to."""

    def __init__(self, workdir, leaf_key, leaf_cert, **options):
        self.workdir = workdir
        self.leaf_key, self.leaf_cert = leaf_key, leaf_cert
        self.options = options
        self.requests = []
        self.session_pub = None
        self.vault_answers = list(options.get("vault_answers", []))
        self.token_claims = options.get("token_claims")
        self.checked = {}

    def __call__(self, request):
        url = request.full_url
        self.requests.append(request)
        headers = {k.lower(): v for k, v in request.header_items()}
        if url.startswith("http://169.254.169.254/opc/v2/"):
            assert headers.get("authorization") == "Bearer Oracle"
            tail = url.split("/opc/v2/")[1]
            if tail == "instance/regionInfo":
                return io.BytesIO(json.dumps({
                    "realmKey": "oc1", "realmDomainComponent": "oraclecloud.com",
                    "regionKey": "PHX", "regionIdentifier": "us-phoenix-1"}).encode())
            return io.BytesIO({"identity/cert.pem": self.leaf_cert,
                               "identity/key.pem": self.leaf_key,
                               "identity/intermediate.pem": self.leaf_cert}[tail])
        assert url.startswith("https://"), url
        if url == "https://auth.us-phoenix-1.oraclecloud.com/v1/x509":
            return self.federate(request, headers)
        if url.startswith("https://secrets.vaults.us-phoenix-1.oci.oraclecloud.com/20190301/secretbundles/"):
            return self.vault(request, headers)
        raise AssertionError("unexpected URL " + url)

    def federate(self, request, headers):
        body = request.data
        auth = parse_auth(headers["authorization"])
        assert headers["x-content-sha256"] == base64.b64encode(hashlib.sha256(body).digest()).decode()
        assert headers["content-length"] == str(len(body))
        assert auth["headers"] == "(request-target) date host content-length content-type x-content-sha256"
        names = auth["headers"].split()[1:]
        signing = "\n".join(["(request-target): post /v1/x509"] + [
            f"{n}: {headers[n]}" for n in names])
        pub = sh("openssl", "x509", "-pubkey", "-noout", stdin=self.leaf_cert)
        self.checked["federation_signed_by_instance_key"] = verify(
            pub, signing, auth["signature"], self.workdir)
        self.checked["federation_key_id"] = auth["keyId"]
        payload = json.loads(body)
        self.checked["federation_payload_keys"] = sorted(payload)
        self.session_pub = ("-----BEGIN PUBLIC KEY-----\n" + payload["publicKey"] +
                            "\n-----END PUBLIC KEY-----\n").encode()
        if self.options.get("federation_error"):
            raise self.options["federation_error"]()
        claims = self.token_claims or {"exp": 4_000_000_000, "tenant": TENANCY}
        return io.BytesIO(json.dumps({"token": jwt(claims)}).encode())

    def vault(self, request, headers):
        if self.vault_answers:
            answer = self.vault_answers.pop(0)
            if isinstance(answer, Exception):
                raise answer
        auth = parse_auth(headers["authorization"])
        path = request.full_url.split("oraclecloud.com", 1)[1]
        signing = "\n".join([f"(request-target): get {path}", f"date: {headers['date']}",
                             f"host: {headers['host']}"])
        self.checked["vault_signed_by_session_key"] = verify(
            self.session_pub, signing, auth["signature"], self.workdir)
        self.checked["vault_key_id"] = auth["keyId"]
        self.checked["vault_path"] = path
        content = base64.b64encode(json.dumps(PAYLOAD).encode()).decode()
        return io.BytesIO(json.dumps({"secretBundleContent": {
            "contentType": "BASE64", "content": content}}).encode())


def http_error(status, code):
    return urllib.error.HTTPError("https://x", status, "err", {},
                                  io.BytesIO(json.dumps({"code": code}).encode()))


class Clock:
    def __init__(self):
        self.now = 1_000_000.0
        self.slept = []

    def time(self):
        return self.now

    def sleep(self, seconds):
        self.slept.append(seconds)
        self.now += seconds


class OciSecretTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        d = Path(cls.tmp.name)
        subprocess.run(
            ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2",
             "-keyout", str(d / "k.pem"), "-out", str(d / "c.pem"), "-subj",
             f"/CN=instance/OU=opc-tenant:{TENANCY}/OU=opc-instance:ocid1.instance.oc1.phx.abc"],
            check=True, capture_output=True)
        cls.key, cls.cert = (d / "k.pem").read_bytes(), (d / "c.pem").read_bytes()

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def setUp(self):
        self.work = tempfile.TemporaryDirectory()
        self.addCleanup(self.work.cleanup)
        self.clock = Clock()
        self.cfg = {"cloud": "oci", "region": "us-phoenix-1", "secret_id": SECRET_OCID,
                    "secret_version": "3", "oci_dynamic_group": "fort-dg",
                    "oci_policy": "fort-secret-read"}

    def fetch(self, cloud=None, **options):
        cloud = cloud or Cloud(self.work.name, self.key, self.cert, **options)
        got = oci.fetch_secret_bundle(self.cfg, open_url=cloud, clock=self.clock.time,
                                      sleep=self.clock.sleep)
        return got, cloud

    def test_oci_signing_strings_match_fixed_vectors(self):
        # contract: SEC-002
        get = oci.signing_string("GET", "/20190301/secretbundles/x?versionNumber=3", [
            ("date", "Thu, 05 Jan 2014 21:31:40 GMT"), ("host", "secrets.vaults.example")])
        self.assertEqual(get, "\n".join([
            "(request-target): get /20190301/secretbundles/x?versionNumber=3",
            "date: Thu, 05 Jan 2014 21:31:40 GMT", "host: secrets.vaults.example"]))
        post = oci.signing_string("POST", "/v1/x509", [
            ("date", "D"), ("host", "H"), ("content-length", "7"),
            ("content-type", "application/json"), ("x-content-sha256", "S")])
        self.assertEqual(post.splitlines()[0], "(request-target): post /v1/x509")
        self.assertEqual(post.splitlines()[-1], "x-content-sha256: S")
        header = oci.authorization("key-id", "(request-target) date host", "c2ln")
        self.assertEqual(header, 'Signature version="1",keyId="key-id",algorithm="rsa-sha256",'
                                 'headers="(request-target) date host",signature="c2ln"')

    def test_oci_fetch_reads_the_exact_secret_version_with_the_session_token(self):
        # contract: SEC-002
        got, cloud = self.fetch()
        self.assertEqual(got, PAYLOAD)
        fingerprint = sh("openssl", "x509", "-noout", "-fingerprint", "-sha1",
                         stdin=self.cert).decode().split("=")[1].strip()
        self.assertEqual(cloud.checked["federation_key_id"],
                         f"{TENANCY}/fed-x509/{fingerprint}")
        self.assertEqual(cloud.checked["federation_payload_keys"],
                         ["certificate", "intermediateCertificates", "publicKey"])
        # The federation request is signed by the instance key; the Vault read by the
        # session key made for that request, under `ST$<token>`.
        self.assertTrue(cloud.checked["federation_signed_by_instance_key"])
        self.assertTrue(cloud.checked["vault_signed_by_session_key"])
        self.assertTrue(cloud.checked["vault_key_id"].startswith("ST$"))
        self.assertEqual(cloud.checked["vault_path"],
                         f"/20190301/secretbundles/{SECRET_OCID}?versionNumber=3")
        urls = [r.full_url for r in cloud.requests]
        hosts = {u.split("/")[2] for u in urls if not u.startswith("http://169.254")}
        self.assertEqual(hosts, {"auth.us-phoenix-1.oraclecloud.com",
                                 "secrets.vaults.us-phoenix-1.oci.oraclecloud.com"})

    def test_oci_every_call_verifies_tls(self):
        # contract: ARC-006
        _, cloud = self.fetch()
        for request in cloud.requests:
            url = request.full_url
            self.assertTrue(url.startswith("https://") or url.startswith("http://169.254.169.254/opc/v2/"), url)
        # The real opener goes through the unredirected, bounded `open_url` of the bootstrap,
        # which uses urllib's default context: system CAs and hostname checking.
        source = (SHARED / "bootstrap.py").read_text()
        self.assertNotIn("CERT_NONE", source)
        self.assertNotIn("_create_unverified_context", source)
        self.assertNotIn("CERT_NONE", (SHARED / "oci_secret.py").read_text())

    def test_oci_refuses_a_tampered_or_expired_token(self):
        # contract: SEC-002
        for claims in ({"exp": 1_000_030, "tenant": TENANCY},          # expires within the margin
                       {"exp": 4_000_000_000, "tenant": "ocid1.tenancy.oc1..other"},
                       {"tenant": TENANCY}):                           # no expiry at all
            with self.subTest(claims=claims):
                cloud = Cloud(self.work.name, self.key, self.cert, token_claims=claims)
                with self.assertRaises(oci.OciError) as raised:
                    self.fetch(cloud)
                self.assertEqual(raised.exception.stage, "token")
                self.assertFalse(any("secretbundles" in r.full_url for r in cloud.requests))
        with patch.object(oci, "jwt_claims", side_effect=ValueError("bad")):
            with self.assertRaises(oci.OciError):
                self.fetch()

    def test_oci_retries_only_not_authorised_within_ten_minutes_then_stops_naming_group_and_policy(self):
        # contract: SEC-002
        # Not authorised twice (the IAM first-boot race), then success.
        got, _ = self.fetch(vault_answers=[http_error(404, "NotAuthorizedOrNotFound"),
                                           http_error(403, "NotAuthorized")])
        self.assertEqual(got, PAYLOAD)
        self.assertEqual(len(self.clock.slept), 2)
        self.assertTrue(self.clock.slept[1] >= self.clock.slept[0])
        # Never authorised: a hard stop at ten minutes that names the group and the policy.
        self.clock = Clock()
        always = [http_error(404, "NotAuthorizedOrNotFound") for _ in range(100)]
        with self.assertRaises(oci.OciError) as raised:
            self.fetch(vault_answers=always)
        self.assertLessEqual(sum(self.clock.slept), 600 + 60)
        self.assertGreaterEqual(sum(self.clock.slept), 540)
        message = str(raised.exception)
        self.assertIn("fort-dg", message)
        self.assertIn("fort-secret-read", message)
        # Anything else stops at once, with no retry.
        for error in (http_error(500, "InternalServerError"), http_error(400, "InvalidParameter"),
                      urllib.error.URLError("tls failure"), ValueError("malformed"),
                      http_error(302, "Found")):
            with self.subTest(error=repr(error)):
                self.clock = Clock()
                with self.assertRaises(oci.OciError):
                    self.fetch(vault_answers=[error])
                self.assertEqual(self.clock.slept, [])
        # Federation refused as not authorised is retried the same way.
        self.clock = Clock()
        with self.assertRaises(oci.OciError):
            self.fetch(federation_error=lambda: http_error(401, "NotAuthenticated"))
        self.assertGreater(len(self.clock.slept), 3)

    def test_oci_nothing_secret_reaches_arguments_logs_or_the_disk(self):
        # contract: SEC-002
        calls = []
        real_run = subprocess.run

        def spy(args, *a, **kw):
            calls.append(list(map(str, args)))
            return real_run(args, *a, **kw)

        failing = http_error(500, "InternalServerError")
        out, err = io.StringIO(), io.StringIO()
        # A private temp directory, so other processes sharing the machine's cannot disturb the check.
        private = tempfile.TemporaryDirectory()
        self.addCleanup(private.cleanup)
        with patch.object(tempfile, "tempdir", private.name), \
                patch.dict(os.environ, {"TMPDIR": private.name}), \
                patch("subprocess.run", spy), patch("sys.stdout", out), patch("sys.stderr", err):
            self.fetch()
            with self.assertRaises(oci.OciError) as raised:
                self.fetch(vault_answers=[failing])
        needles = [MARKER, self.key.decode().splitlines()[1], "BEGIN"]
        for needle in needles:
            self.assertFalse(any(needle in " ".join(c) for c in calls), needle)
            self.assertNotIn(needle, out.getvalue() + err.getvalue())
            self.assertNotIn(needle, str(raised.exception))
        # The key reaches openssl on a pipe (`/dev/fd/N`), never as a file path or an argument.
        signs = [c for c in calls if "-sign" in c]
        self.assertTrue(signs)
        self.assertTrue(all(c[c.index("-sign") + 1].startswith("/dev/fd/") for c in signs))
        self.assertEqual(os.listdir(private.name), [])

    def test_oci_refuses_a_certificate_without_a_tenancy(self):
        # contract: SEC-002
        other = Path(self.work.name) / "o.pem"
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2",
                        "-keyout", str(other) + ".key", "-out", str(other), "-subj", "/CN=nobody"],
                       check=True, capture_output=True)
        cloud = Cloud(self.work.name, self.key, other.read_bytes())
        with self.assertRaises(oci.OciError) as raised:
            self.fetch(cloud)
        self.assertEqual(raised.exception.stage, "certificate")

    def test_oci_refuses_a_malformed_realm_or_secret_content(self):
        # contract: SEC-002
        class BadRealm(Cloud):
            def __call__(self, request):
                if request.full_url.endswith("instance/regionInfo"):
                    return io.BytesIO(json.dumps({
                        "realmDomainComponent": "evil.example/x", "regionIdentifier": "us-phoenix-1"}).encode())
                return super().__call__(request)

        with self.assertRaises(oci.OciError):
            self.fetch(BadRealm(self.work.name, self.key, self.cert))

        class BadContent(Cloud):
            def vault(self, request, headers):
                super().vault(request, headers)
                return io.BytesIO(json.dumps({"secretBundleContent": {
                    "contentType": "TEXT", "content": "x"}}).encode())

        with self.assertRaises(oci.OciError):
            self.fetch(BadContent(self.work.name, self.key, self.cert))


if __name__ == "__main__":
    unittest.main()
