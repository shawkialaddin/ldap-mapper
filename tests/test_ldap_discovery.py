"""Offline tests: python3 -m unittest discover tests"""
import os
import stat
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import ldap_discovery as ld  # noqa: E402


def entry(dn, **attrs):
    return ld.Entry({"dn": dn, "raw_attributes": {k: [v.encode()] for k, v in attrs.items()}})


def meta(name, single=True, blocked=()):
    return {"technical_name": name, "single_valued": single, "max": None, "value_type": "string",
            "_blocked": list(blocked)}


def right(dn, *writable, known=True):
    return {"dn": dn, "known": known, "allowed": None, "writable": set(writable)}


ALICE, BOB = entry("CN=alice,OU=A,DC=x"), entry("CN=bob,OU=B,DC=x")


class Attributes(unittest.TestCase):
    def report(self, name, rights, must=(), **kw):
        return ld.attribute_report(name, meta(name, **kw), [ALICE, BOB], rights, set(must), "cn")

    def test_verdicts(self):
        a, b = ALICE.dn, BOB.dn
        cases = [([right(a, "title"), right(b, "title")], "yes"), ([right(a, "title"), right(b)], "partial"),
                 ([right(a), right(b)], "no"), ([right(a, known=False)], "unknown")]
        for rights, expected in cases:
            self.assertEqual(self.report("title", rights)["writable"], expected)

    def test_schema_block_beats_permission(self):
        item = self.report("directReports", [right(ALICE.dn, "directreports")], blocked=["back_link"])
        self.assertEqual(item["writable"], "no")

    def test_rdn_is_not_modifiable(self):
        self.assertEqual(self.report("cn", [right(ALICE.dn, "cn")])["writable"], "no")

    def test_mandatory_cannot_be_cleared(self):
        ops = self.report("sn", [right(ALICE.dn, "sn")], must=["sn"], single=False)["operations"]
        self.assertEqual(ops, {"set": "yes", "add_value": "yes", "clear": "no"})

    def test_refused_test_write_overrules_announced_right(self):
        item = self.report("title", [right(ALICE.dn, "title")])
        ld.apply_tests([item], {"title": {"set": "denied", "error": "x", "clear": None}})
        self.assertEqual((item["writable"], item["operations"]["set"]), ("no", "no"))


class FakeServer:
    """One attribute with a real limit; optionally breaks the all-or-nothing rule."""

    def __init__(self, limit, in_bytes=False, rolls_back=True, value=b"Boss"):
        self.limit, self.in_bytes, self.rolls_back, self.values = limit, in_bytes, rolls_back, [value]
        self.result, self.response = {}, []

    def search(self, base, *_, **__):
        self.result = {"result": 0, "description": "success"}
        self.response = [{"type": "searchResEntry", "dn": base, "raw_attributes": {"title": list(self.values)}}]

    def modify(self, dn, changes):
        steps = changes["title"]
        values = [v if isinstance(v, bytes) else v.encode() for v in steps[0][1]]
        size = max([len(v) if self.in_bytes else len(v.decode()) for v in values] or [0])
        if size > self.limit:
            code = 19
        elif len(steps) == 1 or not self.rolls_back:
            self.values, code = values, 0 if len(steps) == 1 else 16
        else:
            code = 16
        self.result = {"result": code, "description": "code %d" % code}


class AutomaticTests(unittest.TestCase):
    def run_on(self, server, schema_max):
        info = dict(meta("title"), max=schema_max, min=1)
        return ld.test_limits(ld.Prober(server, None), ALICE.dn, info, [BOB.dn], "DC=x")

    def test_finds_limit_with_and_without_schema_hint(self):
        for real, schema_max in ((128, 128), (50, 128), (50, None), (1, None), (777, 128), (777, 20000)):
            server = FakeServer(real)
            result = self.run_on(server, schema_max)
            if real > (schema_max or real):
                self.assertIs(result["schema_limit_enforced"], False)
            else:
                self.assertEqual(result["max_length"], real)
            self.assertEqual(server.values, [b"Boss"])

    def test_bytes_or_characters(self):
        self.assertEqual(self.run_on(FakeServer(64), 64)["length_counted_in"], "characters")
        self.assertEqual(self.run_on(FakeServer(64, in_bytes=True), 64)["length_counted_in"], "bytes")

    def test_server_without_rollback_is_restored_and_stops(self):
        server = FakeServer(128, rolls_back=False)
        with self.assertRaises(ld.NotRolledBack):
            self.run_on(server, 128)
        self.assertEqual(server.values, [b"Boss"])

    def test_sensitive_attributes_are_never_probed(self):
        for name in ("userPassword", "unicodePwd", "userAccountControl", "sAMAccountName", "servicePrincipalName"):
            self.assertFalse(ld.can_probe(meta(name)))


class Helpers(unittest.TestCase):
    def test_parent_dn_with_escaped_comma(self):
        self.assertEqual(ld.parent_dn(r"CN=Doe\, Jo,OU=Staff,DC=x"), "OU=Staff,DC=x")

    def test_own_entry(self):
        me = entry("CN=svc,DC=x", sAMAccountName="odoo.svc", userPrincipalName="odoo.svc@x")
        self.assertTrue(ld.is_own_entry(me, "odoo.svc@x", None))
        self.assertTrue(ld.is_own_entry(me, None, "u:X\\odoo.svc"))
        self.assertFalse(ld.is_own_entry(ALICE, "odoo.svc@x", "u:X\\odoo.svc"))

    def test_report_is_private(self):
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "r.json")
            ld.write_private(path, {})
            self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)


if __name__ == "__main__":
    unittest.main()
