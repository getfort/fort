"""OCI entry point: only the secret fetch differs, and the host firewall gets one rule."""

import sys
import unittest
from pathlib import Path
from unittest.mock import patch

SHARED = Path(__file__).resolve().parents[1] / "shared"
sys.path.insert(0, str(SHARED))
import bootstrap  # noqa: E402
import oci_bootstrap as entry  # noqa: E402


class Fake:
    def __init__(self, present=False, reject_at=3, save_ok=True):
        self.commands, self.present, self.reject_at, self.save_ok = [], present, reject_at, save_ok

    def __call__(self, args):
        self.commands.append(list(args))
        if args[:2] == ["iptables", "-C"]:
            return (0 if self.present else 1), ""
        if args[:2] == ["iptables", "-S"]:
            rules = ["-P INPUT ACCEPT"] + ["-A INPUT -m state --state RELATED,ESTABLISHED -j ACCEPT"] * (
                self.reject_at - 1) + ["-A INPUT -j REJECT --reject-with icmp-host-prohibited"]
            return 0, "\n".join(rules)
        if args[0] == "netfilter-persistent":
            return (0 if self.save_ok else 1), ""
        return 0, ""


class EntryPointTests(unittest.TestCase):
    def test_oci_console_port_rule_is_added_once_and_touches_nothing_else(self):
        # contract: ARC-007
        fake = Fake()
        entry.open_console_port(fake)
        rule = ["-p", "tcp", "--dport", "7451", "-m", "conntrack", "--ctstate", "NEW", "-j", "ACCEPT"]
        self.assertEqual(fake.commands, [
            ["iptables", "-C", "INPUT"] + rule,
            ["iptables", "-S", "INPUT"],
            ["iptables", "-I", "INPUT", "3"] + rule,        # ahead of the image's reject rule
            ["netfilter-persistent", "save"],
        ])
        # The rule already there: nothing is inserted, but the set is still saved.
        again = Fake(present=True)
        entry.open_console_port(again)
        self.assertEqual(again.commands, [["iptables", "-C", "INPUT"] + rule, ["netfilter-persistent", "save"]])
        # Whatever the layout, no flush, policy, delete or other port is ever touched.
        for reject_at in (1, 2, 5):
            f = Fake(reject_at=reject_at)
            entry.open_console_port(f)
            for command in f.commands:
                self.assertNotIn(command[1] if len(command) > 1 else "", ("-F", "-P", "-D", "-X", "-R"))
                if "--dport" in command:
                    self.assertEqual(command[command.index("--dport") + 1], "7451")
            self.assertEqual(f.commands[2][3], str(reject_at))

    def test_oci_save_is_retried_when_the_rule_is_already_live(self):
        # contract: CON-006
        class Stateful(Fake):
            def __call__(self, args):
                done = super().__call__(args)
                if args[:2] == ["iptables", "-I"]:
                    self.present = True  # inserted in memory
                return done

        fake = Stateful(save_ok=False)
        with self.assertRaises(RuntimeError):
            entry.open_console_port(fake)          # inserted, save failed
        self.assertTrue(fake.present)
        fake.save_ok = True
        before = len(fake.commands)
        entry.open_console_port(fake)              # the retry: no insert, but it saves
        retry = fake.commands[before:]
        self.assertEqual(retry[-1], ["netfilter-persistent", "save"])
        self.assertFalse(any(c[:2] == ["iptables", "-I"] for c in retry))

    def test_oci_failed_firewall_step_stops_the_bootstrap(self):
        # contract: CON-006
        with self.assertRaises(RuntimeError):
            entry.open_console_port(Fake(save_ok=False))
        with patch.object(entry, "open_console_port", side_effect=RuntimeError("x")), \
                patch.object(bootstrap, "main") as main:
            self.assertEqual(entry.main(), 1)
        main.assert_not_called()

    def test_oci_entry_point_replaces_only_the_oci_secret_fetch(self):
        # contract: ARC-006
        original = bootstrap.Host
        try:
            with patch.object(entry, "open_console_port"), \
                    patch.object(bootstrap, "main", return_value=0) as main:
                self.assertEqual(entry.main(), 0)
                self.assertIs(bootstrap.Host, entry.OciHost)
                main.assert_called_once_with()
        finally:
            bootstrap.Host = original
        # Every method but `secret` is the shared host's own.
        own = {n for n in vars(entry.OciHost) if not n.startswith("__")}
        self.assertEqual(own, {"secret"})
        host = entry.OciHost.__new__(entry.OciHost)
        with patch.object(entry.oci_secret, "fetch_secret_bundle", return_value={"k": "v"}) as fetch:
            self.assertEqual(host.secret({"cloud": "oci"}), {"k": "v"})
        fetch.assert_called_once()
        with patch.object(bootstrap.Host, "secret", return_value="shared") as shared:
            self.assertEqual(host.secret({"cloud": "gcp"}), "shared")
            self.assertEqual(host.secret({"cloud": "aws"}), "shared")
        self.assertEqual(shared.call_count, 2)


if __name__ == "__main__":
    unittest.main()
