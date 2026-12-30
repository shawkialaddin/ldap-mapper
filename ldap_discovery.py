#!/usr/bin/env python3
"""List which LDAP / Active Directory user fields a service account can write.

The JSON report holds field names, types, limits and fixed reason codes only.
It never holds user names, DNs, field values, host names, accounts or server
messages, and none of these are printed.

Limits are tested with modify requests whose last step always fails, so the
server judges the value and then discards the whole request (RFC 4511, 4.6).
Use --read-only to send no modify requests.

Dependencies are bundled in ./vendor. Python 3.8+.
"""
import argparse
import base64
import getpass
import json
import os
import ssl
import sys
import warnings

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "vendor"))
warnings.filterwarnings("ignore")

from ldap3 import (  # noqa: E402
    ANONYMOUS, BASE, MODIFY_DELETE, MODIFY_REPLACE, NONE, SCHEMA, SIMPLE, SUBTREE, Connection, Server, Tls,
)
from ldap3.core.exceptions import LDAPException  # noqa: E402
from ldap3.utils.conv import escape_filter_chars  # noqa: E402

RECOVERY_FILE = "ldap_discovery_recovery.json"
MAX_TEST_LENGTH = 10000
EFFECTIVE_RIGHTS = "1.3.6.1.4.1.42.2.27.9.5.2"  # 389-DS, FreeIPA

# Odoo field -> LDAP field; the first one that exists is used.
ODOO_MAP = [
    ("hr.employee.parent_id", ["manager"]),
    ("hr.employee.name", ["displayName", "cn"]),
    ("hr.employee.job_title", ["title"]),
    ("hr.employee.department_id", ["department", "departmentNumber", "ou"]),
    ("hr.employee.company_id", ["company", "o"]),
    ("hr.employee.work_email", ["mail"]),
    ("hr.employee.work_phone", ["telephoneNumber"]),
    ("hr.employee.mobile_phone", ["mobile"]),
    ("hr.employee.work_location_id", ["physicalDeliveryOfficeName", "l"]),
    ("hr.employee.barcode", ["employeeID", "employeeNumber"]),
]

# (attributeSyntax, oMSyntax) on Active Directory
AD_TYPES = {
    ("2.5.5.1", 127): "dn", ("2.5.5.3", 27): "text", ("2.5.5.4", 20): "text", ("2.5.5.5", 19): "ascii",
    ("2.5.5.5", 22): "ascii", ("2.5.5.6", 18): "digits", ("2.5.5.8", 1): "boolean", ("2.5.5.9", 2): "integer",
    ("2.5.5.9", 10): "integer", ("2.5.5.10", 4): "binary", ("2.5.5.11", 23): "datetime",
    ("2.5.5.11", 24): "datetime", ("2.5.5.12", 64): "text", ("2.5.5.16", 65): "integer",
}
# Last number of 1.3.6.1.4.1.1466.115.121.1.x elsewhere
RFC_TYPES = {
    "7": "boolean", "11": "country", "12": "dn", "15": "text", "24": "datetime", "26": "ascii", "27": "integer",
    "28": "jpeg", "36": "digits", "40": "binary", "41": "text", "44": "ascii", "50": "phone",
}
LENGTH_TYPES = {"text", "ascii", "digits", "phone"}

# Never tested: passwords, logon and security settings.
NEVER_TEST = {
    "userpassword", "unicodepwd", "dbcspwd", "ntpwdhistory", "lmpwdhistory", "supplementalcredentials",
    "pwdlastset", "useraccountcontrol", "accountexpires", "lockouttime", "samaccountname", "samaccounttype",
    "userprincipalname", "serviceprincipalname", "altsecurityidentities", "sidhistory", "admincount",
    "primarygroupid", "ntsecuritydescriptor", "msds-keycredentiallink", "userparameters",
    "msds-allowedtoactonbehalfofotheridentity", "msds-allowedtodelegateto", "scriptpath", "logonhours",
    "userworkstations", "objectclass", "usercertificate", "userpkcs12", "usersmimecertificate",
    "iscriticalsystemobject", "controlaccessrights", "mspkiaccountcredentials", "mspkidpapimasterkeys",
    "mspki-credentialroamingtokens", "fsmoroleowner",
}


class Problem(Exception):
    """An error with a fixed, safe text."""


class NotRolledBack(Exception):
    """The server kept a test value."""


def log(message):
    print(message, file=sys.stderr, flush=True)


# -- LDAP ------------------------------------------------------------------

def search(conn, base, flt, scope=SUBTREE, attrs=("1.1",), limit=0, controls=None):
    """[(dn, {lowercase name: [bytes]})]"""
    rows, cookie = [], None
    while True:
        conn.search(base, flt, search_scope=scope, attributes=list(attrs), controls=controls,
                    paged_size=None if scope == BASE else 500, paged_cookie=cookie)
        rows += [(r["dn"], {k.lower(): v for k, v in r["raw_attributes"].items()})
                 for r in conn.response or [] if r.get("type") == "searchResEntry"]
        control = (conn.result.get("controls") or {}).get("1.2.840.113556.1.4.319")
        cookie = control["value"]["cookie"] if control else None
        if conn.result["result"] or not cookie or (limit and len(rows) >= limit):
            return rows


def read(conn, dn, attrs, controls=None):
    rows = search(conn, dn, "(objectClass=*)", BASE, attrs, controls=controls)
    return rows[0][1] if rows else None


def texts(row, name):
    return [v.decode("utf-8", "replace") for v in (row or {}).get(name.lower(), [])]


def first(row, name, default=""):
    return (texts(row, name) or [default])[0]


def number(row, name):
    value = first(row, name)
    return int(value) if value.lstrip("-").isdigit() else None


def connect(args, password):
    tls = None if args.no_tls else Tls(
        validate=ssl.CERT_NONE if args.insecure_skip_verify else ssl.CERT_REQUIRED, ca_certs_file=args.ca_file,
        version=ssl.PROTOCOL_TLS if args.insecure_skip_verify else ssl.PROTOCOL_TLS_CLIENT)
    use_ssl = not (args.no_tls or args.starttls)
    server = Server(args.host, port=args.port or (636 if use_ssl else 389), use_ssl=use_ssl, tls=tls,
                    get_info=NONE, connect_timeout=args.timeout)
    conn = Connection(server, user=args.bind_dn, password=password, receive_timeout=args.timeout,
                      authentication=SIMPLE if args.bind_dn else ANONYMOUS, auto_referrals=False,
                      check_names=False, return_empty_attributes=False)
    try:
        conn.open()
        if args.starttls and not conn.start_tls():
            raise Problem("The server refused StartTLS.")
        if not conn.bind():
            raise Problem("Login refused (%s)." % conn.result["description"])
    except LDAPException as exc:
        # The library's own text can contain the certificate and host names.
        reason = str(exc).lower()
        if "match" in reason and "certificate" in reason:
            raise Problem("The host name does not match the server certificate.") from None
        if "certificate" in reason:
            raise Problem("The server certificate is not trusted. Pass your CA with --ca-file.") from None
        raise Problem("Cannot connect to the server.") from None
    return conn


# -- Schema: {lowercase name: field} ---------------------------------------

def field(name, vtype, single, low=None, high=None, blocked=None):
    return {"name": name, "type": vtype, "single": single, "min": low, "max": high, "blocked": blocked}


def ad_schema(conn, base):
    rows = [r for _, r in search(conn, base, "(objectClass=attributeSchema)", attrs=[
        "lDAPDisplayName", "attributeSyntax", "oMSyntax", "isSingleValued", "rangeLower", "rangeUpper",
        "systemOnly", "systemFlags", "linkID"])]
    links = {number(r, "linkID"): first(r, "lDAPDisplayName") for r in rows}
    schema = {}
    for row in rows:
        name, link = first(row, "lDAPDisplayName"), number(row, "linkID") or 0
        blocked = None
        if link % 2:
            blocked = "written_from_other_side:" + links.get(link - 1, "unknown")
        elif first(row, "systemOnly") == "TRUE" or (number(row, "systemFlags") or 0) & 4:
            blocked = "server_managed"
        schema[name.lower()] = field(
            name, AD_TYPES.get((first(row, "attributeSyntax"), number(row, "oMSyntax")), "other"),
            first(row, "isSingleValued") == "TRUE", number(row, "rangeLower"), number(row, "rangeUpper"), blocked)
    return schema


def ad_mandatory(conn, base, classes):
    must, seen, queue = set(), set(), list(classes)
    while queue:
        name = queue.pop().lower()
        if name in seen:
            continue
        seen.add(name)
        for _, row in search(conn, base, "(&(objectClass=classSchema)(lDAPDisplayName=%s))" % escape_filter_chars(name),
                             attrs=["mustContain", "systemMustContain", "subClassOf", "auxiliaryClass",
                                    "systemAuxiliaryClass"]):
            must |= {a.lower() for a in texts(row, "mustContain") + texts(row, "systemMustContain")}
            queue += texts(row, "subClassOf") + texts(row, "auxiliaryClass") + texts(row, "systemAuxiliaryClass")
    return must


def as_list(value):
    return list(value) if isinstance(value, (list, tuple)) else [value] if value else []


def rfc_schema(info):
    types, schema = info.attribute_types, {}

    def inherited(attr, key, depth=0):
        parents = as_list(attr.superior)
        if getattr(attr, key) or not parents or depth > 10 or parents[0] not in types:
            return getattr(attr, key)
        return inherited(types[parents[0]], key, depth + 1)

    for oid in types:
        attr = types[oid]
        names = as_list(attr.name) or [attr.oid]
        limit = inherited(attr, "min_length")  # ldap3's name for the {n} upper bound
        item = field(names[0], RFC_TYPES.get((inherited(attr, "syntax") or "").rpartition(".")[2], "other"),
                     bool(attr.single_value), None, int(limit) if limit else None,
                     "server_managed" if attr.no_user_modification or attr.collective else None)
        for name in names:
            schema[name.lower()] = item
    return schema


def rfc_classes(info, classes):
    must, may, seen, queue = set(), set(), set(), list(classes)
    while queue:
        name = queue.pop()
        if name.lower() in seen or name not in info.object_classes:
            continue
        seen.add(name.lower())
        item = info.object_classes[name]
        must |= {a.lower() for a in as_list(item.must_contain)}
        may |= {a.lower() for a in as_list(item.may_contain)}
        queue += as_list(item.superior)
    return must, may


# -- Users (kept in memory only) -------------------------------------------

def parent_dn(dn):
    i = 0
    while i < len(dn):
        if dn[i] == ",":
            return dn[i + 1:]
        i += 2 if dn[i] == "\\" else 1
    return ""


def pick_users(conn, args, base, is_ad):
    """DNs only, taken in turns from every OU because rights differ per OU."""
    account = args.bind_dn or ""
    if args.user_filter:
        flt = args.user_filter
    elif is_ad:
        login = escape_filter_chars(account.split("\\")[-1].split("@")[0] or "-")
        # Built-in accounts and the service account itself have special rights.
        flt = ("(&(objectCategory=person)(objectClass=user)(!(isCriticalSystemObject=TRUE))"
               "(!(sAMAccountName=%s))(!(userPrincipalName=%s)))" % (login, escape_filter_chars(account or "-")))
    else:
        flt = "(|(objectClass=inetOrgPerson)(objectClass=posixAccount)(objectClass=person))"
    groups = {}
    for dn, _ in search(conn, base, flt, limit=max(1000, args.sample * 40)):
        if dn.lower() != account.lower():
            groups.setdefault(parent_dn(dn).lower(), []).append(dn)
    users, groups = [], list(groups.values())
    while groups and len(users) < args.sample:
        users += [g.pop(0) for g in groups][:args.sample - len(users)]
        groups = [g for g in groups if g]
    if not users:
        raise Problem("No users found. Set --base-dn or --user-filter.")
    return users


# -- Rights: [(dn, known fields or None for all, writable fields)] ----------

def ad_rights(conn, users):
    rows = []
    for dn in users:
        row = read(conn, dn, ["allowedAttributes", "allowedAttributesEffective"])
        allowed = {a.lower() for a in texts(row, "allowedAttributes")}
        rows.append((dn, allowed, {a.lower() for a in texts(row, "allowedAttributesEffective")}))
    return rows


def ds389_rights(conn, users, account):
    rows = []
    for dn in users:
        row = read(conn, dn, ["*"], [(EFFECTIVE_RIGHTS, True, ("dn:" + (account or "")).encode())])
        flags = dict(p.strip().lower().split(":", 1)
                     for p in first(row, "attributeLevelRights").split(",") if ":" in p)
        rows.append((dn, set(flags), {n for n, f in flags.items() if "w" in f}))
    return rows


# -- Automatic tests -------------------------------------------------------

def private_file(path, data):
    tmp = path + ".tmp"
    if os.path.lexists(tmp):
        os.unlink(tmp)
    with os.fdopen(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w", encoding="utf-8") as fh:
        fh.write(data + "\n")
    os.replace(tmp, path)


class Tester:
    """Step 1 sets a test value; step 2 removes a value that cannot be there.
    Step 2 always fails and cancels step 1. An error about step 2 means the
    server had accepted step 1."""

    def __init__(self, conn, reconnect):
        self.conn, self.reconnect, self.lost = conn, reconnect, 0

    def value(self, dn, name):
        row = read(self.conn, dn, [name])
        if row is None:
            raise Problem("A test user can no longer be read.")
        return row.get(name.lower(), [])

    def send(self, dn, name, values, never):
        before = self.value(dn, name)
        try:
            self.conn.modify(dn, {name: [(MODIFY_REPLACE, values), (MODIFY_DELETE, [never])]})
            code = self.conn.result["result"]
        except LDAPException:
            self.lost += 1  # some servers drop the connection on oversized requests
            if self.lost > 3:
                raise
            code, self.conn = -1, self.reconnect()
        self.check_unchanged(dn, name, values, before, code)
        if code in (16, 18):
            return "accepted"
        if code == 50:
            return "denied"
        return "rejected" if code in (11, 17, 19, 20, 21, 34, 53, 65) else "unclear"

    def check_unchanged(self, dn, name, values, before, code):
        now = self.value(dn, name)
        changed = sorted(now) != sorted(before)
        if not changed and code != 0:
            return
        sent = sorted((v if isinstance(v, bytes) else v.encode()).lower() for v in values)
        if changed and sorted(v.lower() for v in now) != sent:
            return  # somebody else changed it meanwhile; leave it alone
        if changed:
            self.conn.modify(dn, {name: [(MODIFY_REPLACE, before)]})
            if sorted(self.value(dn, name)) != sorted(before):
                private_file(RECOVERY_FILE, json.dumps({
                    "dn": dn, "field": name, "original_base64": [base64.b64encode(v).decode() for v in before]}))
                raise NotRolledBack("not_restored")
        raise NotRolledBack("restored")


def sample_values(item, others, base):
    """([valid values], a valid value that is never stored)"""
    size = max(1, item["min"] or 1)
    low = item["min"] or 0
    return {
        "text": (["a" * size, "b" * size], "z" * size), "ascii": (["a" * size, "b" * size], "z" * size),
        "digits": (["1" * size, "2" * size], "9" * size), "phone": (["1" * size, "2" * size], "9" * size),
        "integer": ([str(low), str(low + 1)], str(low + 2)), "boolean": (["TRUE"], "FALSE"),
        "country": (["US", "GB"], "FR"), "dn": (others[:2], base),
        "datetime": (["20200101000000.0Z", "20200102000000.0Z"], "20200103000000.0Z"),
        "binary": ([b"\x01" * size, b"\x02" * size], b"\x03" * size),
        "jpeg": ([b"\xff\xd8\xff\xe0\x01"], b"\xff\xd8\xff\xe0\x02"),
    }.get(item["type"], (["1"], "2"))


def rdn(dn):
    return dn.split("=", 1)[0].strip().lower()


def testable(item, dn, schema):
    return not item["blocked"] and item["name"].lower() not in NEVER_TEST and schema.get(rdn(dn)) is not item


def test_rights(tester, users, names, schema, base):
    """For servers that do not report rights: try each field on each user."""
    rows = []
    for dn in users:
        others, known, writable = [u for u in users if u != dn] or [dn], set(), set()
        for name in sorted(names):
            if testable(schema[name], dn, schema):
                values, never = sample_values(schema[name], others, base)
                result = tester.send(dn, schema[name]["name"], values[:1], never)
                if result in ("accepted", "denied"):
                    known.add(name)
                if result == "accepted":
                    writable.add(name)
        rows.append((dn, known, writable))
    return rows


def test_field(tester, dn, item, others, base):
    values, never = sample_values(item, others, base)

    def ok(*vals):
        return tester.send(dn, item["name"], list(vals), never) == "accepted"

    result = {"set": tester.send(dn, item["name"], values[:1], never)}
    if result["set"] != "accepted":
        return result
    result["clear"] = ok()
    if len(values) > 1:
        result["add"] = ok(*values)
    if item["type"] == "dn":
        result["must_exist"] = not ok("CN=ldap-mapper-does-not-exist," + base)
    if item["type"] not in LENGTH_TYPES:
        return result

    char, low = values[0][0], len(values[0])
    limit = item["max"] if item["max"] and low <= item["max"] < MAX_TEST_LENGTH else None
    high = limit + 1 if limit else MAX_TEST_LENGTH
    if ok(char * high):
        result["max_length"] = None
    elif limit and ok(char * limit):
        result["max_length"] = limit
    else:
        while high - low > 1:
            middle = (low + high) // 2
            low, high = (middle, high) if ok(char * middle) else (low, middle)
        result["max_length"] = low
    if item["type"] == "text":
        result["arabic"] = ok("\u062a" * len(values[0]))
        if result["arabic"] and result["max_length"]:
            result["unit"] = "characters" if ok("\u062a" * result["max_length"]) else "bytes"
    return result


# -- Report ----------------------------------------------------------------

def field_report(name, item, rights, mandatory, tested, is_ad):
    """Only schema facts and fixed words may be added here."""
    out = {"name": item["name"]}
    if item["blocked"]:
        return dict(out, writable="no", reason=item["blocked"])
    if any(rdn(dn) == name for dn, _, _ in rights):
        return dict(out, writable="no", reason="rename_only")
    out["type"] = item["type"]
    if item["type"] in LENGTH_TYPES:
        out.update(max_length=item["max"], limit_source="schema")
    known = [writable for _, fields, writable in rights if name in fields]
    count = sum(name in writable for writable in known)
    if not known:
        return dict(out, writable="unknown", reason="not_determined")
    if not count or (tested or {}).get("set") == "denied":
        return dict(out, writable="no", reason="no_permission")
    if (tested or {}).get("set") == "rejected":
        return dict(out, writable="unknown", reason="test_value_rejected")
    tested = tested or {}
    out.update(writable="yes" if count == len(known) else "some_users")
    out["operations"] = ["set"] + (["add"] if tested.get("add", not item["single"]) and not item["single"] else []) \
        + (["clear"] if not mandatory and tested.get("clear", True) else [])
    if item["type"] in LENGTH_TYPES:
        if "max_length" in tested and (tested["max_length"] or not is_ad):
            out.update(max_length=tested["max_length"], limit_source="tested")
        if (item["min"] or 0) > 1:
            out["min_length"] = item["min"]
        if "arabic" in tested:
            out["accepts_arabic"] = tested["arabic"]
        if "unit" in tested:
            out["length_unit"] = tested["unit"]
    elif item["type"] == "integer" and item["max"] is not None:
        out["max_value"] = item["max"]
    if "must_exist" in tested:
        out["value_must_exist"] = tested["must_exist"]
    return out


def build_report(fields, server_type, tests, encrypted, read_only):
    by_name = {f["name"].lower(): f for f in fields}
    mapping = []
    for odoo, candidates in ODOO_MAP:
        found = next((by_name[c.lower()] for c in candidates if c.lower() in by_name), None)
        mapping.append({"odoo_field": odoo, "ldap_field": found and found["name"],
                        "writable": found["writable"] if found else "no",
                        "max_length": found.get("max_length") if found else None})
    manager = by_name.get("manager", {"writable": "no", "reason": "field_missing"})
    problems = [manager["reason"]] if "reason" in manager else []
    problems += ["some_users_not_writable"] if manager["writable"] == "some_users" else []
    problems += ["server_is_read_only"] if read_only else []
    problems += [] if encrypted else ["connection_not_encrypted"]
    return {
        "server_type": server_type,
        "tests": tests,
        "manager_sync": {"ready": manager["writable"] == "yes" and not problems, "problems": problems},
        "odoo_mapping": mapping,
        "writable_fields": [f for f in fields if f["writable"] in ("yes", "some_users")],
        "other_fields": [f for f in fields if f["writable"] not in ("yes", "some_users")],
    }


def safe_json(report):
    """Last guard: every DN contains '=' and every address '@'; the report needs neither."""
    data = json.dumps(report, indent=2)
    if "=" in data or "@" in data:
        raise Problem("Report blocked: it would have contained directory data.")
    return data


# -- Main ------------------------------------------------------------------

def parse_args(argv):
    p = argparse.ArgumentParser(description="List which LDAP user fields a service account can write.",
                                epilog="Password: LDAP_BIND_PASSWORD, --password-file or a prompt.")
    p.add_argument("--host", required=True)
    p.add_argument("--port", type=int, help="default 636, or 389 without LDAPS")
    p.add_argument("--bind-dn", help="the account Odoo will use: DN or user@domain")
    p.add_argument("--password-file")
    p.add_argument("--base-dn", help="where the users are")
    p.add_argument("--user-filter")
    p.add_argument("--sample", type=int, default=25, help="users to check (default 25)")
    p.add_argument("--output", default="ldap_discovery.json")
    p.add_argument("--timeout", type=int, default=30)
    p.add_argument("--read-only", action="store_true", help="send no test requests")
    p.add_argument("--ca-file", help="your internal CA, PEM")
    tls = p.add_mutually_exclusive_group()
    tls.add_argument("--starttls", action="store_true")
    tls.add_argument("--no-tls", action="store_true", help="unsafe: password sent in clear text")
    p.add_argument("--insecure-skip-verify", action="store_true", help="unsafe: do not check the certificate")
    args = p.parse_args(argv)
    if args.sample < 1:
        p.error("--sample must be at least 1")
    return args


def get_password(args):
    if not args.bind_dn:
        return None
    if args.password_file:
        with open(args.password_file, encoding="utf-8") as fh:
            password = fh.read().rstrip("\r\n")
    else:
        password = os.environ.get("LDAP_BIND_PASSWORD") or getpass.getpass("Password: ")
    if not password:
        raise Problem("The password is empty.")  # servers may treat it as anonymous
    return password


def run(args):
    password = get_password(args)
    if args.no_tls or args.insecure_skip_verify:
        log("WARNING: this connection is not secure.")
    conn = connect(args, password)
    root = read(conn, "", ["supportedCapabilities", "supportedControl", "objectClass", "namingContexts",
                           "defaultNamingContext", "schemaNamingContext", "subschemaSubentry"]) or {}
    capabilities = texts(root, "supportedCapabilities")
    is_ad = "1.2.840.113556.1.4.800" in capabilities or "1.2.840.113556.1.4.1851" in capabilities
    has_rights_control = EFFECTIVE_RIGHTS in texts(root, "supportedControl")
    server_type = ("active_directory" if is_ad else "389ds" if has_rights_control else
                   "openldap" if "OpenLDAProotDSE" in texts(root, "objectClass") else "ldap")
    read_only = "1.2.840.113556.1.4.1920" in capabilities or args.port in (3268, 3269)
    base = args.base_dn or first(root, "defaultNamingContext") or first(root, "namingContexts")
    if not base:
        raise Problem("Set --base-dn.")

    users = pick_users(conn, args, base, is_ad)
    classes = {c for dn in users for c in texts(read(conn, dn, ["objectClass"]), "objectClass")}
    if is_ad:
        schema_base = first(root, "schemaNamingContext")
        schema, mandatory = ad_schema(conn, schema_base), ad_mandatory(conn, schema_base, classes)
        rights = ad_rights(conn, users)
        names = set().union(*(known for _, known, _ in rights)) & set(schema)
    else:
        conn.server.get_info = SCHEMA
        conn.server.get_info_from_server(conn)
        if not conn.server.schema:
            raise Problem("This account cannot read the schema.")
        schema = rfc_schema(conn.server.schema)
        mandatory, optional = rfc_classes(conn.server.schema, classes)
        mandatory = {schema[n]["name"].lower() for n in mandatory if n in schema}
        names = mandatory | {schema[n]["name"].lower() for n in optional if n in schema}
        rights = ds389_rights(conn, users, args.bind_dn) if has_rights_control else [(dn, set(), set()) for dn in users]
    if not names:
        raise Problem("This account cannot see any user field.")

    tests, status, code = {}, "done", 0
    tester = Tester(conn, lambda: connect(args, password))
    if args.read_only or read_only:
        status = "skipped"
    else:
        log("Testing limits; nothing is kept.")
        try:
            if not is_ad and not has_rights_control:
                rights = test_rights(tester, users, names, schema, base)
            for name in sorted(names):
                dn = next((d for d, _, w in rights if name in w and testable(schema[name], d, schema)), None)
                if dn and schema[name]["type"] != "other":
                    tests[name] = test_field(tester, dn, schema[name], [u for u in users if u != dn] or [dn], base)
        except NotRolledBack as exc:
            status, code = "stopped_server_kept_a_test_value", 2
            log("STOPPED: the server kept a test value. " + (
                "The original is back." if str(exc) == "restored" else
                "It could NOT be restored; the original is in %s (private file)." % RECOVERY_FILE))
        except (LDAPException, Problem):
            status, code = "stopped_connection_problem", 1
            log("STOPPED: connection problem; the report is incomplete.")

    fields = [field_report(n, schema[n], rights, n in mandatory, tests.get(n), is_ad) for n in sorted(names)]
    report = build_report(fields, server_type, status, not args.no_tls, read_only)
    private_file(args.output, safe_json(report))
    log("Writable fields: %d. Manager sync ready: %s. Report saved." % (
        len(report["writable_fields"]), "yes" if report["manager_sync"]["ready"] else "no"))
    return code


def main(argv=None):
    args = parse_args(argv)
    try:
        return run(args)
    except Problem as exc:
        log("ERROR: %s" % exc)
    except KeyboardInterrupt:
        log("Cancelled.")
    except OSError as exc:
        log("ERROR: %s" % (exc.strerror or "file or network error"))
    except Exception as exc:  # a traceback or library message could show directory data
        log("ERROR: unexpected %s." % type(exc).__name__)
    return 1


if __name__ == "__main__":
    sys.exit(main())
