"""Local mode (M25e) on the VM, offline: a fake `fort` CLI and server, a fake host and a fake
output secret. No root, cloud or real Fort is needed."""

import contextlib
import io
import json
import os
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

import test_bootstrap as tb

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "shared"))
import cloud_publish as cp  # noqa: E402
import local_bootstrap as lb  # noqa: E402

PASSWORD = "STAGED-TEMPORARY-PASSWORD-NEVER-LOG"
SUPERSEDED = "superseded: the account is already past delivery"


class Crash(Exception):
    """A power cut at a durable boundary."""


def local_config(cloud="gcp"):
    cfg = tb.config()
    secret = ("projects/p/secrets/fort-local-admin" if cloud == "gcp" else
              "arn:aws:secretsmanager:us-central1:123456789012:secret:fort-local-admin-AbCdEf")
    return dict(cfg, cloud=cloud, auth_mode="local", fort={k: cfg["fort"][k] for k in lb.FORT},
                local={"admin_username": "admin", "output_secret": secret,
                       "output_secret_cloud": cloud})


def handoff_json(pid, epoch=1, expires=None, user="admin"):
    expires = expires or datetime.now(timezone.utc) + timedelta(hours=24)
    return json.dumps({"username": user, "temporary_password": PASSWORD,
                       "expires_at": expires.isoformat().replace("+00:00", "Z"),
                       "console_url": "https://fort.example.com:7451", "principal_id": pid,
                       "epoch": epoch})


class FakeFort:
    """M25d's CLI and server as this card relies on them: handoff staging with resume, finalize
    with its three answers, and sign-in that refuses a credential still pending delivery."""

    def __init__(self):
        self.accounts = {}  # principal id -> {"state", "epoch", "password"}
        self.credentials = self.resets = self.writes = 0
        self.install_json = self.up_pending = False
        self.crash = None  # "s21", "s22" or "s23": inside the console `fort up`
        self.before_activation = lambda: None

    def sign_in(self, password):
        return any(a["password"] == password and a["state"] in ("setup_required", "active")
                   for a in self.accounts.values())

    def valid(self, path, pid):
        try:
            if path.stat().st_mode & 0o777 != 0o600:
                return False
            d = json.loads(path.read_text())
            return (d["principal_id"] == pid and d["epoch"] == self.accounts[pid]["epoch"]
                    and datetime.fromisoformat(d["expires_at"]) > datetime.now(timezone.utc))
        except (OSError, ValueError, KeyError):
            return False

    def console_up(self, args):
        folder = Path(args[args.index("--local-handoff-dir") + 1])
        path = folder / (args[args.index("--local-admin-username") + 1] + ".json")
        self.up_pending = True
        if any(a["state"] in ("setup_required", "active") for a in self.accounts.values()):
            return self.finish()  # ADMIN_EXISTS: no account, no file
        pending = [p for p, a in self.accounts.items() if a["state"] == "delivery_pending"]
        if pending and not self.valid(path, pending[0]):
            return 1, ("error: the administrator was staged but never delivered; run "
                       "`sudo fort admin local reset " + pending[0] + "`")
        if not pending:  # STAGED: the one pending account and its one credential
            pid = "01JD" + "%022d" % (len(self.accounts) + 1)
            self.accounts[pid] = {"state": "delivery_pending", "epoch": 1, "password": PASSWORD}
            self.credentials += 1
            self.writes += 1
            cp.durable(path, handoff_json(pid))  # as the CLI: renamed, then its directory synced
        for step in ("s21", "s22", "s23"):
            if self.crash == step:
                raise Crash(step)
        return self.finish()

    def finish(self):
        self.install_json, self.up_pending = True, False
        return 0, ""

    def finalize(self, pid, epoch):
        a = self.accounts.get(pid)
        if a and a["epoch"] == epoch and a["state"] == "delivery_pending":
            self.before_activation()
            a["state"] = "setup_required"
            return 0, "activated\n"
        if a and a["epoch"] == epoch and a["state"] == "setup_required":
            return 0, "already active\n"
        if a and a["epoch"] > epoch and a["state"] in ("setup_required", "active"):
            return 0, SUPERSEDED + "\n"
        return 1, "error: delivery is not pending; run `sudo fort admin local reset " + pid + "`"

    def operator_finishes_setup(self, pid):
        self.accounts[pid].update(state="active", epoch=self.accounts[pid]["epoch"] + 1,
                                  password="PERMANENT")


class LocalFakeHost(tb.FakeOps, lb.LocalHost):
    owner = os.getuid()

    def __init__(self, root):
        super().__init__(root)
        self.fort = FakeFort()
        self.payload = {"tls_certificate": "CERT", "tls_private_key": tb.MARKER}
        self.consoles = []
        self.crash_after = None  # "up" or "finalize"

    def secret(self, cfg):
        return self.payload

    def run(self, args, **kwargs):
        if "up" in args and "--no-console" in args:
            self.fort.install_json = True
        if "doctor" in args and (self.fort.up_pending or not self.fort.install_json):
            raise RuntimeError("doctor: install unfinished")
        return super().run(args, **kwargs)

    def up(self, args):
        args = list(map(str, args))
        self.commands.append(args)
        finalize = "finalize" in args
        code, text = (self.fort.finalize(args[4], int(args[6])) if finalize else
                      self.fort.console_up(args))
        if code:
            self.stage += lb.reset_hint(text)
            raise RuntimeError("command failed during " + self.stage)
        if self.crash_after == ("finalize" if finalize else "up"):
            raise Crash(self.crash_after)
        return text

    def console(self, ip, hostname, cert):
        self.consoles.append((ip, hostname, str(cert)))


class FakePublisher:
    """An output secret that, like AWS, adds no second version for a repeated request token."""

    def __init__(self, fort):
        self.fort, self.calls, self.versions = fort, [], {}
        self.crash = self.deny = False

    def publish(self, cfg, body, epoch, pid):
        # The staged credential is inert until finalize: published first, activated after.
        assert not self.fort.sign_in(json.loads(body)["temporary_password"])
        token = cp.request_token(pid, epoch)
        self.calls.append((epoch, pid, token))
        if self.deny:
            raise cp.PublishError("access denied")
        self.versions.setdefault(token, body)
        if self.crash:
            raise Crash("cloud accepted")


BOUNDARIES = ("s21", "s22", "s23", "up", "provisioning", "staged", "cloud accepted",
              "published", "finalize", "active", "deleted", "complete")
ACTIVATED = ("finalize", "active", "deleted", "complete")


def tempfile_dir(case):
    tmp = tempfile.TemporaryDirectory()
    case.addCleanup(tmp.cleanup)
    return Path(tmp.name)


class LocalCase(unittest.TestCase):
    cloud = "gcp"

    def setUp(self):
        self.tmp = tempfile_dir(self)
        self.cfg = local_config(self.cloud)
        self.host = LocalFakeHost(self.tmp)
        self.pub = FakePublisher(self.host.fort)
        chown = patch.object(tb.boot.os, "fchown")
        chown.start()
        self.addCleanup(chown.stop)

    def install(self, host=None, pub=None):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            lb.install_local(self.cfg, host or self.host, pub or self.pub)
        return out.getvalue()

    def record(self, host=None):
        return json.loads((host or self.host).path("local-delivery.json").read_text())

    def handoff(self, host=None):
        return (host or self.host).work / "handoff/admin.json"

    @contextlib.contextmanager
    def crash_at(self, host, pub, boundary):
        save, delete = cp.Progress.save, lb.Handoff.delete

        def saving(rec, state, *a):
            save(rec, state, *a)
            if state == boundary:
                raise Crash(state)

        def deleting(hand):
            delete(hand)
            raise Crash("deleted")
        host.fort.crash = boundary if boundary.startswith("s2") else None
        host.crash_after = boundary if boundary in ("up", "finalize") else None
        pub.crash = boundary == "cloud accepted"
        with patch.object(cp.Progress, "save", saving), patch.object(
                lb.Handoff, "delete", deleting if boundary == "deleted" else delete):
            yield
        host.fort.crash = host.crash_after = None
        pub.crash = False

    def assert_complete(self, host, pub, versions=1):
        fort = host.fort
        self.assertEqual(self.record(host)["state"], "complete")
        self.assertTrue(host.path("done").exists())
        self.assertEqual((fort.resets, fort.credentials, len(fort.accounts)), (0, 1, 1))
        self.assertTrue(fort.install_json and not fort.up_pending)
        self.assertFalse(self.handoff(host).exists())
        self.assertEqual(len(set(pub.calls)), 1, "every publication uses one epoch and token")
        self.assertEqual(len(pub.versions), versions)
        self.assertFalse(any("reset" in c for c in host.commands))


class FaultInjection(LocalCase):
    # contract: OPS-019
    def test_ops_019_cloud_retry_same_epoch_no_second_admin(self):
        for boundary in BOUNDARIES:
            with self.subTest(boundary=boundary):
                host = LocalFakeHost(tempfile_dir(self))
                pub = FakePublisher(host.fort)
                with self.crash_at(host, pub, boundary), self.assertRaises(Crash):
                    self.install(host, pub)
                self.assertEqual(host.fort.sign_in(PASSWORD), boundary in ACTIVATED)
                if boundary not in ACTIVATED:
                    host.fort.before_activation = lambda: self.assertFalse(
                        host.fort.sign_in(PASSWORD))
                self.install(host, pub)
                self.assert_complete(host, pub)
                self.assertEqual(host.fort.writes, 1, "a resumed `fort up` rewrites nothing")
                self.assertTrue(host.fort.sign_in(PASSWORD))
                before = len(host.commands)
                self.install(host, pub)
                self.assertEqual(len(host.commands), before)

    # contract: OPS-019
    def test_handoff_removed_after_activation_still_completes(self):
        for boundary in ACTIVATED:
            with self.subTest(boundary=boundary):
                host = LocalFakeHost(tempfile_dir(self))
                pub = FakePublisher(host.fort)
                with self.crash_at(host, pub, boundary), self.assertRaises(Crash):
                    self.install(host, pub)
                self.handoff(host).unlink(missing_ok=True)
                self.install(host, pub)
                self.assert_complete(host, pub)

    # contract: OPS-019
    def test_setup_finished_between_activation_and_retry_is_superseded(self):
        with self.crash_at(self.host, self.pub, "finalize"), self.assertRaises(Crash):
            self.install()
        pid = self.record()["principal_id"]
        self.host.fort.operator_finishes_setup(pid)
        out = self.install()
        self.assert_complete(self.host, self.pub)
        self.assertIn("delete the void secret version", out)
        self.assertEqual(self.host.fort.accounts[pid]["state"], "active")
        self.assertFalse(self.host.fort.sign_in(PASSWORD))

    # contract: OPS-019
    def test_abandoned_staging_stays_inert(self):
        with self.crash_at(self.host, self.pub, "staged"), self.assertRaises(Crash):
            self.install()
        self.handoff().unlink()
        self.assertFalse(self.host.fort.sign_in(PASSWORD))
        self.assertEqual([a["state"] for a in self.host.fort.accounts.values()],
                         ["delivery_pending"])


class RetryMatrix(LocalCase):
    """Every row of impl-plan §3's retry matrix."""

    def crash(self, boundary):
        with self.crash_at(self.host, self.pub, boundary), self.assertRaises(Crash):
            self.install()

    def fails_naming_reset(self):
        with self.assertRaises(RuntimeError):
            self.install()
        pid = next(iter(self.host.fort.accounts))
        self.assertIn("sudo fort admin local reset " + pid, self.host.stage)
        self.assertEqual((self.host.fort.resets, self.host.fort.credentials), (0, 1))
        self.assertFalse(self.host.fort.sign_in(PASSWORD))
        self.assertFalse(self.host.path("done").exists())

    # contract: OPS-019
    def test_none_none_runs_the_whole_sequence(self):
        out = self.install()
        self.assert_complete(self.host, self.pub)
        self.assertIn("Fort bootstrap ready: https://fort.example.com:7451", out)
        self.assertNotIn(PASSWORD, out)
        # The readiness message names the principal a reset needs, as the record does.
        self.assertIn("administrator principal " + self.record()["principal_id"], out)

    # contract: OPS-019
    def test_none_with_a_file_resumes_fort_up(self):
        self.crash("s22")
        self.host.path("local-delivery.json").unlink()
        self.install()
        self.assert_complete(self.host, self.pub)
        self.assertEqual(self.host.fort.writes, 1)

    # contract: OPS-019
    def test_provisioning_with_a_file_resumes_and_a_mismatched_file_names_reset(self):
        self.crash("s23")
        self.assertEqual(self.record()["state"], "provisioning")
        tb.boot.atomic(self.handoff(), handoff_json("01JD" + "9" * 22), 0o600)
        self.fails_naming_reset()
        self.assertEqual(self.record()["state"], "provisioning")

    # contract: OPS-019
    def test_provisioning_without_a_file_repeats_the_stage_once(self):
        self.crash("provisioning")
        self.assertEqual(self.host.fort.accounts, {})
        self.install()
        self.assert_complete(self.host, self.pub)

    # contract: OPS-019
    def test_provisioning_without_a_file_after_staging_names_reset(self):
        self.crash("s21")
        self.handoff().unlink()
        self.fails_naming_reset()

    # contract: OPS-019
    def test_staged_with_a_file_publishes_the_same_epoch(self):
        self.crash("staged")
        self.install()
        self.assert_complete(self.host, self.pub)

    # contract: OPS-019
    def test_staged_with_a_missing_or_expired_file_stops_naming_reset(self):
        self.crash("staged")
        self.handoff().unlink()
        self.fails_naming_reset()
        self.assertEqual(self.record()["state"], "staged")
        pid = self.record()["principal_id"]
        past = datetime.now(timezone.utc) - timedelta(minutes=1)
        tb.boot.atomic(self.handoff(), handoff_json(pid, expires=past), 0o600)
        self.fails_naming_reset()
        self.assertFalse(self.handoff().exists(), "an expired file is deleted")
        self.assertEqual(self.pub.calls, [])

    # contract: OPS-019
    def test_published_finalizes_from_the_record_alone(self):
        self.crash("published")
        self.handoff().unlink()
        self.install()
        self.assert_complete(self.host, self.pub)

    # contract: OPS-019
    def test_published_finalize_still_pending_elsewhere_names_reset(self):
        self.crash("published")
        pid = self.record()["principal_id"]
        self.host.fort.accounts[pid]["epoch"] = 2  # an interrupted root reset moved it on
        self.fails_naming_reset()
        self.assertEqual(self.record()["state"], "published")

    # contract: OPS-019
    def test_active_deletes_the_file_and_completes(self):
        self.crash("active")
        self.assertTrue(self.handoff().exists())
        self.install()
        self.assert_complete(self.host, self.pub)

    # contract: OPS-019
    def test_complete_or_done_skips_provisioning_and_publication(self):
        self.crash("complete")
        before = len(self.host.commands)
        self.install()
        self.assertFalse(any("--console" in c or "finalize" in c
                             for c in self.host.commands[before:]))
        self.assert_complete(self.host, self.pub)

    # contract: OPS-019
    def test_ops_019_existing_install_never_rebootstrap(self):
        self.host.fort.accounts["01JD" + "0" * 22] = {"state": "active", "epoch": 3,
                                                     "password": "THEIRS"}
        out = self.install()
        self.assertIn("an administrator exists; nothing was published", out)
        self.assertEqual((self.pub.calls, self.host.fort.credentials), ([], 0))
        self.assertFalse(any("finalize" in c or "reset" in c for c in self.host.commands))
        self.assertEqual(self.record()["state"], "complete")
        before = len(self.host.commands)
        self.install()
        self.assertEqual(len(self.host.commands), before, "a second run is a no-op")


class Protections(LocalCase):
    # contract: SEC-001
    def test_sec_001_cloud_handoff_owner_mode(self):
        synced = []
        real_fsync = os.fsync

        def fsync(fd):
            synced.append((os.fstat(fd).st_mode & 0o170000) == 0o040000)
            real_fsync(fd)
        self.host.fort.before_activation = lambda: (
            self.assertTrue(self.handoff().exists(), "the file outlives publication"),
            self.assertEqual(self.handoff().stat().st_mode & 0o777, 0o600),
            self.assertEqual(self.handoff().parent.stat().st_mode & 0o777, 0o700),
            self.assertFalse(self.host.fort.sign_in(PASSWORD), "unusable before finalize"))
        with patch.object(lb.os, "fsync", side_effect=fsync):
            self.install()
        self.assertFalse(self.handoff().exists())
        self.assertIn(True, synced, "the directory is synced after the delete")
        for bad in ("dir mode", "file mode", "dir symlink", "file symlink", "owner"):
            with self.subTest(bad=bad):
                host = LocalFakeHost(tempfile_dir(self))
                pub = FakePublisher(host.fort)
                with self.crash_at(host, pub, "staged"), self.assertRaises(Crash):
                    self.install(host, pub)
                path = self.handoff(host)
                if bad == "dir mode":
                    path.parent.chmod(0o755)
                elif bad == "file mode":
                    path.chmod(0o640)
                elif bad == "dir symlink":
                    path.parent.rename(host.work / "elsewhere")
                    path.parent.symlink_to(host.work / "elsewhere")
                elif bad == "file symlink":
                    path.rename(host.work / "elsewhere.json")
                    path.symlink_to(host.work / "elsewhere.json")
                else:
                    host.owner = os.getuid() + 1
                with self.assertRaises((RuntimeError, OSError)):
                    self.install(host, pub)
                self.assertEqual((pub.calls, self.record(host)["state"]), ([], "staged"))

    # contract: CON-006
    def test_con_006_local_remote_console_requires_tls(self):
        self.install()
        base, console = [c for c in self.host.commands if c[1:2] == ["up"]]
        self.assertEqual(base[1:], ["up", "--api-addr", "127.0.0.1", "--yes", "--local-auth",
                                    "--no-console"])
        for flag, value in (("--console-listen", "10.2.0.4:7451"),
                            ("--console-public-url", "https://fort.example.com:7451"),
                            ("--console-tls-cert", str(self.host.etc / "tls.pem")),
                            ("--console-tls-key", str(self.host.etc / "tls.key")),
                            ("--local-delivery", "handoff"),
                            ("--local-handoff-dir", str(self.host.work / "handoff"))):
            self.assertEqual(console[console.index(flag) + 1], value)
        self.assertIn("--console", console)
        self.assertFalse(any(a.startswith("--oidc") or "client" in a
                             for c in self.host.commands for a in c))
        self.assertEqual(self.host.consoles, [("10.2.0.4", "fort.example.com",
                                               str(self.host.etc / "tls.pem"))])
        for payload in ({"tls_certificate": "CERT"},
                        dict(self.host.payload, console_oidc_client_secret="x")):
            with self.subTest(payload=sorted(payload)):
                host = LocalFakeHost(tempfile_dir(self))
                host.payload = payload
                with self.assertRaises(RuntimeError):
                    self.install(host)
                self.assertFalse(any("--console" in c for c in host.commands))


if __name__ == "__main__":
    unittest.main()
