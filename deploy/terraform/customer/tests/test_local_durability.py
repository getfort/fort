"""Local mode (M25e): every record and marker the onboarding helpers rename into place survives
a power cut. A rename is durable only once its directory is fsynced; the power cut here undoes
every rename whose directory was not, and the retry must still finish without a reset."""

import os
import unittest
from pathlib import Path
from unittest.mock import patch

import test_local_bootstrap as tl


class LostRenames:
    """Renames not yet made durable by an fsync of their directory, undone by `power_cut`."""

    def __init__(self):
        self.pending, self.dirs = {}, {}

    def __enter__(self):
        real_replace, real_fsync, real_open = os.replace, os.fsync, os.open

        def replace(src, dst):
            dst = Path(dst)
            self.pending.setdefault(dst, dst.read_bytes() if dst.exists() else None)
            real_replace(src, dst)

        def opening(path, flags, *a, **k):
            fd = real_open(path, flags, *a, **k)
            self.dirs[fd] = Path(path) if os.path.isdir(path) else None
            return fd

        def fsync(fd):
            real_fsync(fd)
            d = self.dirs.get(fd)
            if d is not None:
                self.pending = {p: old for p, old in self.pending.items() if p.parent != d}

        self.patches = [patch.object(os, "replace", replace), patch.object(os, "fsync", fsync),
                        patch.object(os, "open", opening)]
        for p in self.patches:
            p.start()
        return self

    def __exit__(self, *exc):
        for p in self.patches:
            p.stop()

    def power_cut(self):
        for path, old in self.pending.items():
            if old is None:
                path.unlink(missing_ok=True)
            else:
                path.write_bytes(old)
        self.pending = {}


class Durability(tl.LocalCase):
    # contract: OPS-019
    def test_ops_019_lost_unsynced_renames_recover_without_reset(self):
        for boundary in tl.BOUNDARIES:
            with self.subTest(boundary=boundary):
                host = tl.LocalFakeHost(tl.tempfile_dir(self))
                pub = tl.FakePublisher(host.fort)
                with LostRenames() as lost:
                    with self.crash_at(host, pub, boundary), self.assertRaises(tl.Crash):
                        self.install(host, pub)
                    # Records and markers must be durable. The TLS files and /etc/hostname
                    # (bootstrap.py, unchanged) are written again by every retry, so the power
                    # cut undoes them too and the retry still has to finish.
                    unsynced = {p for p in lost.pending if p.parent == host.work}
                    self.assertEqual(unsynced, set(), "a record or marker was not made durable")
                    lost.power_cut()
                self.install(host, pub)
                self.assert_complete(host, pub)

    def test_every_marker_and_record_rename_is_synced(self):
        with LostRenames() as lost:
            self.install()
            work = self.host.work
            self.assertEqual({p for p in lost.pending if p.parent == work}, set())


if __name__ == "__main__":
    unittest.main()
