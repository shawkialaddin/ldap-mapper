"""Offline tests: python3 -m unittest discover tests"""
import contextlib
import io
import os
import stat
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import ldap_discovery as ld  # noqa: E402

ALICE, BOB = "CN=alice,OU=A,DC=x", "CN=bob,OU=B,DC=x"


class Verdicts(unittest.TestCase):
    def report(self, rights, item=None, tested=None, mandatory=False, name="title"):
        item = item or ld.field(name, "text", False, 1, 64)
        return ld.field_report(name, item, rights, mandatory, tested, True)

    def test_rights(self):
        t = {"title"}
        for rights, expected in (([(ALICE, t, t), (BOB, t, t)], "yes"), ([(ALICE, t, t), (BOB, t, set())], "some_users"),
                                 ([(ALICE, t, set())], "no"), ([(ALICE, set(), set())], "unknown")):
            self.assertEqual(self.report(rights)["writable"], expected)

    def test_overrides(self):
        ok = [(ALICE, {"title"}, {"title"})]
        self.assertEqual(self.report(ok, tested={"set": "denied"})["writable"], "no")
        self.assertEqual(self.report(ok, ld.field("title", "text", True, blocked="server_managed"))["writable"], "no")
        self.assertEqual(self.report(ok, mandatory=True)["operations"], ["set", "add"])
        self.assertEqual(self.report([(ALICE, {"cn"}, {"cn"})], name="cn")["reason"], "rename_only")

    def test_parent_dn_with_escaped_comma(self):
        self.assertEqual(ld.parent_dn(r"CN=Doe\, Jo,OU=Staff,DC=x"), "OU=Staff,DC=x")


class FakeServer:
    """One field with a real limit; can break the all-or-nothing rule."""

    def __init__(self, limit, in_bytes=False, rolls_back=True, restorable=True):
        self.limit, self.in_bytes, self.rolls_back, self.restorable = limit, in_bytes, rolls_back, restorable
        self.values, self.result, self.response = [b"Boss"], {}, []

    def search(self, base, *_, **__):
        self.result = {"result": 0}
        self.response = [{"type": "searchResEntry", "dn": base, "raw_attributes": {"title": list(self.values)}}]

    def modify(self, dn, changes):
        steps = changes["title"]
        values = [v if isinstance(v, bytes) else v.encode() for v in steps[0][1]]
        size = max([len(v) if self.in_bytes else len(v.decode()) for v in values] or [0])
        code = 19 if size > self.limit else 16
        if len(steps) == 1:
            code = 0 if self.restorable else 50
        if code == 0 or (code == 16 and not self.rolls_back):
            self.values = values
        self.result = {"result": code}


class Limits(unittest.TestCase):
    def run_on(self, server, schema_max):
        return ld.test_field(ld.Tester(server, None), ALICE, ld.field("title", "text", True, 1, schema_max), [BOB], "DC=x")

    def test_finds_real_limit_and_keeps_value(self):
        for real, schema_max, found in ((128, 128, 128), (50, 128, 50), (50, None, 50), (1, None, 1),
                                        (777, 128, None), (777, 20000, 777)):
            server = FakeServer(real)
            self.assertEqual(self.run_on(server, schema_max)["max_length"], found)
            self.assertEqual(server.values, [b"Boss"])

    def test_bytes_or_characters(self):
        self.assertEqual(self.run_on(FakeServer(64), 64)["unit"], "characters")
        self.assertEqual(self.run_on(FakeServer(64, in_bytes=True), 64)["unit"], "bytes")

    def test_kept_value_is_restored_and_testing_stops(self):
        server = FakeServer(128, rolls_back=False)
        with self.assertRaises(ld.NotRolledBack):
            self.run_on(server, 128)
        self.assertEqual(server.values, [b"Boss"])

    def test_unrestorable_value_goes_to_private_file_only(self):
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "r.json")
            with mock.patch.object(ld, "RECOVERY_FILE", path), self.assertRaises(ld.NotRolledBack) as caught:
                self.run_on(FakeServer(128, rolls_back=False, restorable=False), 128)
            self.assertEqual(str(caught.exception), "not_restored")
            self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)

    def test_sensitive_fields_are_never_tested(self):
        for name in ("userPassword", "unicodePwd", "userAccountControl", "sAMAccountName", "servicePrincipalName"):
            self.assertFalse(ld.testable(ld.field(name, "text", True), ALICE, {}))


class Privacy(unittest.TestCase):
    def test_guard_blocks_directory_data(self):
        for leak in (ALICE, "alice@example.com"):
            with self.assertRaises(ld.Problem):
                ld.safe_json({"x": leak})

    def test_unexpected_errors_do_not_leak(self):
        err = io.StringIO()
        with mock.patch.object(ld, "run", side_effect=ValueError(ALICE)), contextlib.redirect_stderr(err):
            self.assertEqual(ld.main(["--host", "h"]), 1)
        self.assertNotIn("alice", err.getvalue())


if __name__ == "__main__":
    unittest.main()
