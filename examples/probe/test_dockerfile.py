"""The probe image's base is pinned by digest, like every other image Fort's e2e builds."""

import os
import re
import unittest

DOCKERFILE = os.path.join(os.path.dirname(__file__), "Dockerfile")
PINNED = re.compile(r"^FROM\s+\S+@sha256:[0-9a-f]{64}(\s+AS\s+\S+)?\s*$", re.IGNORECASE)


class DockerfileTests(unittest.TestCase):
    def test_every_base_image_is_pinned_by_digest(self):
        with open(DOCKERFILE, encoding="utf-8") as f:
            froms = [line.strip() for line in f if line.lstrip().upper().startswith("FROM ")]
        self.assertTrue(froms, "the Dockerfile has no FROM line")
        for line in froms:
            self.assertRegex(line, PINNED)

    def test_the_working_directory_belongs_to_the_sandbox_user(self):
        # OpenShell refuses an image whose working directory the sandbox user cannot use; the
        # default, /, is root's.
        with open(DOCKERFILE, encoding="utf-8") as f:
            lines = [line.strip() for line in f if line.strip() and not line.lstrip().startswith("#")]
        user = next(i for i, l in enumerate(lines) if l.upper().startswith("USER "))
        workdirs = [(i, l.split()[1]) for i, l in enumerate(lines) if l.upper().startswith("WORKDIR ")]
        self.assertTrue(workdirs, "no WORKDIR: the image would run in root-owned /")
        last, path = workdirs[-1]
        self.assertLess(last, user)
        self.assertIn("RUN chown 10001:10001 " + path, lines[last + 1:user])
        self.assertEqual(lines[user], "USER 10001:10001")

    def test_the_image_carries_forts_licences_byte_equal_to_the_roots(self):
        # SPA-655: the image holds LICENSE, LICENSE-TRIAL and COMMERCIAL-LICENSE.md; `release
        # preflight` checks the same, so a change to the root files updates these copies too.
        here = os.path.dirname(DOCKERFILE)
        root = os.path.join(here, "..", "..")
        with open(DOCKERFILE, encoding="utf-8") as f:
            text = f.read()
        for name in ("LICENSE", "LICENSE-TRIAL", "COMMERCIAL-LICENSE.md"):
            self.assertIn(name, text, name + " is not COPYed into the image")
            with open(os.path.join(here, name), "rb") as a, open(os.path.join(root, name), "rb") as b:
                self.assertEqual(a.read(), b.read(), name)


if __name__ == "__main__":
    unittest.main()
