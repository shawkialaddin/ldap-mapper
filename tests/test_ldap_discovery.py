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

    def test_live_result_only_replaces_unknown(self):
        unknown = self.report("title", [right(ALICE.dn, known=False)])
        denied = self.report("mail", [right(ALICE.dn)])
        ok = {"result": "success", "error": None}
        ld.apply_live_results([unknown, denied], {"title": ok, "mail": ok})
        self.assertEqual((unknown["writable"], denied["writable"]), ("yes", "no"))


class Helpers(unittest.TestCase):
    def test_parent_dn_with_escaped_comma(self):
        self.assertEqual(ld.parent_dn(r"CN=Doe\, Jo,OU=Staff,DC=x"), "OU=Staff,DC=x")

    def test_own_entry(self):
        me = entry("CN=svc,DC=x", sAMAccountName="odoo.svc", userPrincipalName="odoo.svc@x")
        self.assertTrue(ld.is_own_entry(me, "odoo.svc@x", None))
        self.assertTrue(ld.is_own_entry(me, None, "u:X\\odoo.svc"))
        self.assertFalse(ld.is_own_entry(ALICE, "odoo.svc@x", "u:X\\odoo.svc"))

    def test_verify_needs_explicit_entries(self):
        with self.assertRaises(SystemExit), open(os.devnull, "w") as null:
            old, sys.stderr = sys.stderr, null
            try:
                ld.parse_args(["--host", "h", "--verify-write"])
            finally:
                sys.stderr = old

    def test_report_is_private(self):
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "r.json")
            ld.write_private(path, {})
            self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)


if __name__ == "__main__":
    unittest.main()
