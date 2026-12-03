"""AWS/GCP local mode (M25e, design/18 §2): stage, publish, activate, delete, each step
recorded so a retry resumes. Never a reset, a second account or a printed password."""

import hashlib
import json
import os
import re
import stat
import subprocess
import sys
from datetime import datetime, timezone

import bootstrap as b  # found next to this file, where the boot script writes both
import cloud_publish as cp

FORT = {"hostname", "environment_name", "fort_url", "fort_sha256", "fortd_url", "fortd_sha256"}
DONE = ("activated", "already active", "superseded: the account is already past delivery")


def reset_hint(text):  # only M25d's reset command is kept from `fort` output
    m = re.search(r"fort admin local reset [0-9A-Z]{26}", text or "")
    return "; as root run `sudo " + m[0] + "`" if m else ""


class LocalHost(b.Host):
    owner = 0

    def up(self, args):
        r = subprocess.run(list(map(str, args)), capture_output=True, text=True, timeout=1800,
                           stdin=subprocess.DEVNULL, env={"HOME": "/root", "LANG": "C.UTF-8",
                           "PATH": os.defpath + ":/usr/local/bin:/usr/sbin:/sbin"})
        if r.returncode:
            self.stage += reset_hint(r.stderr)
            raise RuntimeError("command failed during " + self.stage)
        return r.stdout


class Handoff:
    """The file `fort up` writes: 0600 in a 0700 directory, root-owned, no symlinks."""

    def __init__(self, host, user):
        self.host, self.user, self.dir = host, user, host.work / "handoff"
        self.file = self.dir / (user + ".json")

    def check(self, st, mode, kind):
        if not kind(st.st_mode) or st.st_uid != self.host.owner or st.st_mode & 0o7777 != mode:
            raise RuntimeError("unsafe handoff path")

    def read(self):
        self.dir.mkdir(mode=0o700, exist_ok=True)
        for p in (self.host.work, self.dir):
            self.check(os.lstat(p), 0o700, stat.S_ISDIR)
        try:
            fd = os.open(self.file, os.O_RDONLY | os.O_NOFOLLOW)
        except FileNotFoundError:
            return None
        with os.fdopen(fd) as f:
            self.check(os.fstat(fd), 0o600, stat.S_ISREG)
            d = json.loads(f.read(65537))
        when = datetime.fromisoformat(d["expires_at"])
        if (d["username"] != self.user or not cp.ID.fullmatch(d["principal_id"]) or not when.tzinfo
                or type(d["epoch"]) is not int or d["epoch"] < 1
                or not all(isinstance(d[k], str) and d[k] for k in ("temporary_password", "console_url"))):
            raise RuntimeError("invalid handoff file")
        d["expired"] = when <= datetime.now(timezone.utc)
        return d

    def delete(self):
        self.file.unlink(missing_ok=True)
        cp.sync_dir(self.dir)


def deliver(cfg, host, binary, args, publisher):
    hand = Handoff(host, cfg["local"]["admin_username"])
    rec = cp.Progress(host.path("local-delivery.json"), cfg["local"]["output_secret"])
    state, pid, epoch = rec.load()
    if state in (None, "provisioning"):
        hand.read()  # checks the directory before `fort up` writes into it
        rec.save("provisioning")
        host.stage = "console installation"
        host.up(args)  # resumes a valid handoff file, never restages it
        d = hand.read()
        if d is None:
            rec.save("complete")
        else:
            state, pid, epoch = "staged", d["principal_id"], d["epoch"]
            rec.save(state, pid, epoch)
    if not pid:
        return "an administrator exists; nothing was published"
    reset = "; as root run `sudo fort admin local reset " + pid + "`"
    note = "read the first password as local_credential_retrieval says"
    if state == "staged":
        host.stage = "credential publication"
        d = hand.read()
        if not d or d["expired"] or (d["principal_id"], d["epoch"]) != (pid, epoch):
            if d and d["expired"]:
                hand.delete()
            host.stage += ": no unexpired staged credential" + reset
            raise RuntimeError("no credential")
        try:
            publisher.publish(cfg, cp.credential(d), epoch, pid)
        except cp.PublishError as e:
            host.stage += " (" + str(e) + ")"
            raise
        state = "published"
        rec.save(state, pid, epoch)
    if state == "published":
        host.stage = "administrator activation" + reset
        out = host.up([str(binary), "admin", "local", "finalize", pid, "--epoch", str(epoch)])
        if out.strip() not in DONE:
            raise RuntimeError("not activated")
        if out.strip() == DONE[2]:
            note = "setup was already done; delete the void secret version"
        state = "active"
        rec.save(state, pid, epoch)
    if state == "active":
        host.stage = "handoff cleanup"
        hand.delete()
        rec.save("complete", pid, epoch)
    return note + "; administrator principal " + pid  # not secret: what a reset needs


def install_local(cfg, host, publisher=None):
    host.work.mkdir(parents=True, exist_ok=True, mode=0o700)
    host.work.chmod(0o700)
    stamp = hashlib.sha256(json.dumps(cfg, sort_keys=True).encode()).hexdigest()
    for name in ("done", "configuration"):
        p = host.path(name)
        if p.exists() and p.read_text() != stamp:
            raise RuntimeError("configuration changed; use documented maintenance procedure")
    if host.path("done").exists():
        return
    cp.durable(host.path("configuration"), stamp)
    fort, local = cfg["fort"], cfg.get("local") or {}
    user = str(local.get("admin_username"))
    if (cfg.get("auth_mode") != "local" or set(fort) != FORT
            or not re.fullmatch(r"[a-z][a-z0-9-]{1,62}", user)
            or not local.get("output_secret") or local.get("output_secret_cloud") != cfg["cloud"]):
        raise RuntimeError("invalid local-mode configuration")
    host.stage = "binary verification"
    binaries = host.path("bin")
    binaries.mkdir(exist_ok=True, mode=0o700)
    for name in ("fort", "fortd"):
        host.download(fort[name + "_url"], fort[name + "_sha256"], binaries / name)
    binary = binaries / "fort"
    args = [str(binary), "up", "--api-addr", "127.0.0.1", "--yes", "--local-auth"]
    host.stage = "host preparation"
    b.prepare_hostname(host)
    host.stage = "base installation"
    if not host.path("base-installed").exists():
        host.run(args + ["--no-console"])  # the administrator step waits for the console
        cp.durable(host.path("base-installed"), stamp)
    host.stage = "TLS secret"
    payload = host.secret(cfg)
    if set(payload) != {"tls_certificate", "tls_private_key"}:
        raise RuntimeError("local mode takes the TLS certificate and key only")
    b.write_secrets(host, payload, fort["hostname"])
    ip, url = b.private_ip(host), "https://" + fort["hostname"] + ":7451"
    args += ["--console", "--console-listen", ip + ":7451", "--console-public-url", url,
             "--console-tls-cert", str(host.etc / "tls.pem"),
             "--console-tls-key", str(host.etc / "tls.key"),
             "--console-environment-name", fort["environment_name"],
             "--local-admin-username", user, "--local-delivery", "handoff",
             "--local-handoff-dir", str(host.work / "handoff")]
    note = deliver(cfg, host, binary, args, publisher or cp.Publisher())
    host.stage = "readiness verification"
    host.run([str(binary), "doctor"])
    for service in ("fortd", "openshell-gateway"):
        host.run(["systemctl", "is-active", "--quiet", service])
    host.console(ip, fort["hostname"], host.etc / "tls.pem")
    cp.durable(host.path("done"), stamp)
    print("Fort bootstrap ready: " + url + "\nFort: " + note)


def main():
    # As oci_bootstrap does: bootstrap.main's failure handling (only the stage is printed).
    b.Host, b.install = LocalHost, install_local
    return b.main()


if __name__ == "__main__":
    sys.exit(main())
