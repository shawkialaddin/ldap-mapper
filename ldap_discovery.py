#!/usr/bin/env python3
"""Discover what an LDAP / Active Directory service account can write.

Produces a JSON file with the technical name, limits and allowed write
operations of every user attribute, as seen by the account you bind with. Run
it with the SAME account Odoo will use, otherwise the answer is about the wrong
account.

Read-only by default. The only code that modifies the directory is
verify_writes(), which runs only with --verify-write.

All dependencies are bundled in ./vendor. No network access other than the LDAP
server is needed. Python 3.8+.
"""
import argparse
import getpass
import json
import os
import ssl
import sys
import warnings
from datetime import datetime, timezone

if sys.version_info < (3, 8):
    sys.exit("Python 3.8 or newer is required.")

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "vendor"))
warnings.filterwarnings("ignore", category=DeprecationWarning)

from ldap3 import (  # noqa: E402
    ALL_ATTRIBUTES, BASE, MODIFY_REPLACE, NONE, SCHEMA, SUBTREE, SIMPLE, ANONYMOUS,
    Connection, Server, Tls,
)
from ldap3.core.exceptions import LDAPException  # noqa: E402
from ldap3.utils.conv import escape_filter_chars  # noqa: E402

VERSION = "1.0.0"

# --------------------------------------------------------------------------
# Reference tables
# --------------------------------------------------------------------------

# Odoo field -> LDAP attribute. A proposal to review, not something read from
# your Odoo database. First LDAP name that exists in the schema is used.
ODOO_MAP = [
    # model, field, label, ldap candidates, conversion
    ("hr.employee", "parent_id", "Manager", ["manager"],
     "many2one -> DN: look up the manager's LDAP entry and send its full DN. Empty -> delete the attribute."),
    ("hr.employee", "name", "Employee name", ["displayName", "cn"], "text"),
    ("hr.employee", "job_title", "Job title", ["title"], "text"),
    ("hr.employee", "department_id", "Department", ["department", "departmentNumber", "ou"],
     "many2one -> send the department name as text"),
    ("hr.employee", "company_id", "Company", ["company", "o"], "many2one -> send the company name as text"),
    ("hr.employee", "work_email", "Work email", ["mail"], "text"),
    ("hr.employee", "work_phone", "Work phone", ["telephoneNumber"], "text"),
    ("hr.employee", "mobile_phone", "Work mobile", ["mobile"], "text"),
    ("hr.employee", "work_location_id", "Work location", ["physicalDeliveryOfficeName", "l"],
     "many2one -> send the location name as text"),
    ("hr.employee", "barcode", "Badge ID", ["employeeID", "employeeNumber"], "text"),
    ("res.users", "login", "Login (matching key, normally do not write)",
     ["sAMAccountName", "uid", "userPrincipalName"], "text"),
]

AD_CAPABILITIES = {
    "1.2.840.113556.1.4.800": "Active Directory",
    "1.2.840.113556.1.4.1670": "Active Directory (Windows 2003+)",
    "1.2.840.113556.1.4.1791": "LDAP signing/integrity supported",
    "1.2.840.113556.1.4.1851": "Active Directory Lightweight Directory Services (AD LDS)",
    "1.2.840.113556.1.4.1920": "Read-only domain controller (RODC)",
    "1.2.840.113556.1.4.1935": "Active Directory (Windows 2008 R2+)",
    "1.2.840.113556.1.4.2080": "Active Directory (Windows 2012+)",
    "1.2.840.113556.1.4.2237": "Active Directory (Windows 2012 R2+)",
}
OID_RODC = "1.2.840.113556.1.4.1920"
OID_EFFECTIVE_RIGHTS = "1.3.6.1.4.1.42.2.27.9.5.2"  # 389-DS / FreeIPA / RHDS

# AD (attributeSyntax, oMSyntax) -> (type, how to format the value)
AD_SYNTAX = {
    ("2.5.5.1", 127): ("dn", "Full distinguished name of an existing entry"),
    ("2.5.5.2", 6): ("oid", "Object identifier"),
    ("2.5.5.3", 27): ("string_case_sensitive", "Text, case sensitive"),
    ("2.5.5.4", 20): ("string", "Text (teletex)"),
    ("2.5.5.5", 19): ("string_ascii", "Printable ASCII text"),
    ("2.5.5.5", 22): ("string_ascii", "ASCII text (IA5)"),
    ("2.5.5.6", 18): ("string_numeric", "Digits only, as text"),
    ("2.5.5.7", 127): ("dn_binary", "DN with binary: B:<hex length>:<hex>:<dn>"),
    ("2.5.5.8", 1): ("boolean", "TRUE or FALSE (upper case)"),
    ("2.5.5.9", 2): ("integer", "32-bit integer as text"),
    ("2.5.5.9", 10): ("enumeration", "32-bit integer as text"),
    ("2.5.5.10", 4): ("binary", "Raw bytes"),
    ("2.5.5.10", 127): ("binary", "Raw bytes (replica link)"),
    ("2.5.5.11", 23): ("datetime", "UTC time YYMMDDHHMMSSZ"),
    ("2.5.5.11", 24): ("datetime", "Generalized time YYYYMMDDHHMMSS.0Z"),
    ("2.5.5.12", 64): ("string", "Unicode text (UTF-8)"),
    ("2.5.5.13", 127): ("presentation_address", "Presentation address"),
    ("2.5.5.14", 127): ("dn_string", "DN with string: S:<length>:<text>:<dn>"),
    ("2.5.5.15", 66): ("security_descriptor", "NT security descriptor (bytes)"),
    ("2.5.5.16", 65): ("large_integer", "64-bit integer as text (dates are 100ns ticks since 1601-01-01 UTC)"),
    ("2.5.5.17", 4): ("sid", "Security identifier (bytes)"),
}

RFC_SYNTAX = {
    "1.3.6.1.4.1.1466.115.121.1.5": ("binary", "Raw bytes"),
    "1.3.6.1.4.1.1466.115.121.1.7": ("boolean", "TRUE or FALSE (upper case)"),
    "1.3.6.1.4.1.1466.115.121.1.8": ("certificate", "X.509 certificate, DER bytes (use the ;binary option)"),
    "1.3.6.1.4.1.1466.115.121.1.11": ("country", "Two-letter country code"),
    "1.3.6.1.4.1.1466.115.121.1.12": ("dn", "Full distinguished name"),
    "1.3.6.1.4.1.1466.115.121.1.14": ("delivery_method", "Delivery method"),
    "1.3.6.1.4.1.1466.115.121.1.15": ("string", "Unicode text (UTF-8)"),
    "1.3.6.1.4.1.1466.115.121.1.22": ("fax_number", "Facsimile telephone number"),
    "1.3.6.1.4.1.1466.115.121.1.24": ("datetime", "Generalized time YYYYMMDDHHMMSSZ"),
    "1.3.6.1.4.1.1466.115.121.1.26": ("string_ascii", "ASCII text (IA5)"),
    "1.3.6.1.4.1.1466.115.121.1.27": ("integer", "Integer as text"),
    "1.3.6.1.4.1.1466.115.121.1.28": ("jpeg", "JPEG bytes"),
    "1.3.6.1.4.1.1466.115.121.1.34": ("dn_uid", "DN with optional unique identifier"),
    "1.3.6.1.4.1.1466.115.121.1.36": ("string_numeric", "Digits and spaces, as text"),
    "1.3.6.1.4.1.1466.115.121.1.38": ("oid", "Object identifier or schema name"),
    "1.3.6.1.4.1.1466.115.121.1.40": ("binary", "Raw bytes (octet string)"),
    "1.3.6.1.4.1.1466.115.121.1.41": ("postal_address", "Lines separated by $"),
    "1.3.6.1.4.1.1466.115.121.1.44": ("string_ascii", "Printable string"),
    "1.3.6.1.4.1.1466.115.121.1.50": ("telephone", "Telephone number"),
}

# Attributes that the schema calls ordinary but that need special handling.
SPECIAL = {
    "userpassword": "Password attribute: needs an encrypted connection; do not sync from Odoo.",
    "unicodepwd": "Password attribute: write-only, needs an encrypted connection and a quoted UTF-16LE value. "
                  "A reset also depends on the 'Reset Password' right, which this script does not check.",
    "useraccountcontrol": "Bit field that enables/disables the account and sets security flags. "
                          "Read it, change only the bit you need, write it back.",
    "samaccountname": "Login name. For users AD accepts at most 20 characters, whatever the schema says. Changing it changes how the user logs in and breaks matching with res.users.login.",
    "userprincipalname": "Login name. Changing it changes how the user logs in.",
    "manager": "The server does not detect loops (A manages B manages A). Check this in Odoo before writing.",
}

EXIT_OK, EXIT_ERROR, EXIT_VERIFY_FAILED = 0, 1, 2


class DiscoveryError(Exception):
    """A problem the user can act on; shown without a traceback."""


def log(msg):
    print(msg, file=sys.stderr, flush=True)


# --------------------------------------------------------------------------
# LDAP helpers
# --------------------------------------------------------------------------

def text(value):
    return value.decode("utf-8", "replace") if isinstance(value, bytes) else str(value)


class Entry:
    """Search result with case-insensitive access to raw attribute values."""

    def __init__(self, resp):
        self.dn = resp["dn"]
        self.raw = {k.lower(): v for k, v in resp["raw_attributes"].items()}

    def all(self, name):
        return [text(v) for v in self.raw.get(name.lower(), [])]

    def one(self, name, default=None):
        values = self.all(name)
        return values[0] if values else default

    def int(self, name):
        value = self.one(name)
        try:
            return int(value) if value is not None else None
        except ValueError:
            return None

    def bool(self, name):
        return (self.one(name) or "").upper() == "TRUE"


def search(conn, base, flt, scope=SUBTREE, attrs=(), limit=0, controls=None):
    """Paged search. Returns (entries, error text or None)."""
    entries, cookie = [], None
    attrs = list(attrs) or ["1.1"]
    while True:
        page = min(500, limit - len(entries)) if limit else 500
        paged = scope != BASE
        conn.search(base, flt, search_scope=scope, attributes=attrs, controls=controls,
                    paged_size=page if paged else None, paged_cookie=cookie)
        result = conn.result
        entries += [Entry(r) for r in conn.response or [] if r.get("type") == "searchResEntry"]
        if result["result"] != 0:
            return entries, describe(result)
        ctl = (result.get("controls") or {}).get("1.2.840.113556.1.4.319")
        cookie = ctl["value"]["cookie"] if ctl else None
        if not paged or not cookie or (limit and len(entries) >= limit):
            return entries, None


def describe(result):
    message = (result.get("message") or "").strip("\x00 \n")
    return result["description"] + (": " + message if message else "")


def read(conn, dn, attrs, controls=None):
    entries, err = search(conn, dn, "(objectClass=*)", BASE, attrs, controls=controls)
    return (entries[0] if entries else None), err


def connect(args, password):
    if not args.no_tls and not args.insecure_skip_verify:
        if args.ca_file and not os.path.isfile(args.ca_file):
            raise DiscoveryError("CA file not found: %s" % args.ca_file)
    tls = None
    if not args.no_tls:
        tls = Tls(validate=ssl.CERT_NONE if args.insecure_skip_verify else ssl.CERT_REQUIRED,
                  ca_certs_file=args.ca_file, version=ssl.PROTOCOL_TLS_CLIENT
                  if not args.insecure_skip_verify else ssl.PROTOCOL_TLS)
    use_ssl = not args.no_tls and not args.starttls
    port = args.port or (636 if use_ssl else 389)
    server = Server(args.host, port=port, use_ssl=use_ssl, tls=tls, get_info=NONE,
                    connect_timeout=args.timeout)
    conn = Connection(server, user=args.bind_dn, password=password,
                      authentication=SIMPLE if args.bind_dn else ANONYMOUS,
                      receive_timeout=args.timeout, auto_referrals=False,
                      check_names=False, return_empty_attributes=False)
    try:
        conn.open()
        if args.starttls and not conn.start_tls():
            raise DiscoveryError("StartTLS refused: %s" % describe(conn.result))
        if not conn.bind():
            raise DiscoveryError("Bind failed: %s" % describe(conn.result))
    except LDAPException as exc:
        hint = ""
        if "certificate" in str(exc).lower():
            hint = "\nPass your internal CA with --ca-file ca.pem, and use the host name that is in the certificate."
        raise DiscoveryError("Cannot connect to %s:%s: %s%s" % (args.host, port, exc, hint))
    return conn, port


# --------------------------------------------------------------------------
# Server
# --------------------------------------------------------------------------

def discover_server(conn, args, port):
    root, err = read(conn, "", [ALL_ATTRIBUTES, "+"])
    if not root:
        raise DiscoveryError("Cannot read the server's rootDSE: %s" % (err or "no entry returned"))
    caps = root.all("supportedCapabilities")
    controls = root.all("supportedControl")
    is_ad = any(c in caps for c in ("1.2.840.113556.1.4.800", "1.2.840.113556.1.4.1851"))
    if is_ad:
        kind = "active_directory"
    elif OID_EFFECTIVE_RIGHTS in controls:
        kind = "389ds"
    elif "OpenLDAProotDSE" in root.all("objectClass"):
        kind = "openldap"
    else:
        kind = "generic_ldap"
    info = {
        "type": kind,
        "host": args.host,
        "port": port,
        "transport": "plain" if args.no_tls else ("starttls" if args.starttls else "ldaps"),
        "certificate_verified": not (args.no_tls or args.insecure_skip_verify),
        "vendor": root.one("vendorName"),
        "vendor_version": root.one("vendorVersion"),
        "dns_host_name": root.one("dnsHostName"),
        "naming_contexts": root.all("namingContexts"),
        "supported_ldap_versions": root.all("supportedLDAPVersion"),
        "supported_sasl_mechanisms": root.all("supportedSASLMechanisms"),
        "supported_controls": controls,
        "supported_extensions": root.all("supportedExtension"),
        "capabilities": [AD_CAPABILITIES.get(c, c) for c in caps],
        "read_only_server": OID_RODC in caps or port in (3268, 3269),
    }
    return root, info


def discover_limits(conn, root, kind):
    """Server-wide limits. Anything unreadable is reported, not guessed."""
    out = {"query_policy": {}, "password_policy": {}, "not_readable": []}
    if kind != "active_directory":
        out["not_readable"].append(
            "Size, time and page limits are not published over LDAP by this server type; ask the administrator.")
        return out
    config = root.one("configurationNamingContext")
    if config:
        # Site- or DC-specific policies can override the default one.
        policies, err = search(conn, "CN=Services," + config, "(objectClass=queryPolicy)",
                               attrs=["lDAPAdminLimits"])
        for policy in policies:
            out["query_policy"][policy.dn] = dict(
                item.split("=", 1) for item in policy.all("lDAPAdminLimits") if "=" in item)
        if err or not policies:
            out["not_readable"].append("Query policy (MaxPageSize, MaxValRange...): %s" % (err or "not visible"))
    domain = root.one("defaultNamingContext")
    if domain:
        names = ["minPwdLength", "pwdHistoryLength", "lockoutThreshold", "pwdProperties"]
        entry, err = read(conn, domain, names)
        if entry:
            out["password_policy"] = {n: entry.int(n) for n in names if entry.int(n) is not None}
        else:
            out["not_readable"].append("Password policy: %s" % err)
    return out


# --------------------------------------------------------------------------
# Schema: {lowercase name: attribute dict}
# --------------------------------------------------------------------------

def ad_schema(conn, root):
    base = root.one("schemaNamingContext")
    wanted = ["lDAPDisplayName", "attributeID", "attributeSyntax", "oMSyntax", "isSingleValued",
              "rangeLower", "rangeUpper", "systemOnly", "systemFlags", "searchFlags", "linkID", "isDefunct"]
    rows, err = search(conn, base, "(objectClass=attributeSchema)", attrs=wanted)
    if err or not rows:
        raise DiscoveryError("Cannot read the schema: %s" % (err or "no entries visible"))
    names_by_link, schema = {}, {}
    for row in rows:
        if row.int("linkID"):
            names_by_link[row.int("linkID")] = row.one("lDAPDisplayName")
    for row in rows:
        name = row.one("lDAPDisplayName")
        if not name or row.bool("isDefunct"):
            continue
        key = (row.one("attributeSyntax"), row.int("oMSyntax"))
        vtype, fmt = AD_SYNTAX.get(key, ("unknown", "Unknown syntax"))
        link = row.int("linkID") or 0
        blocked = []
        if row.bool("systemOnly"):
            blocked.append("system_only: only the directory itself can set it")
        if (row.int("systemFlags") or 0) & 0x4:
            blocked.append("constructed: calculated by the server, not stored")
        if link % 2:
            blocked.append("back_link: maintained by the server; write '%s' on the other entry instead"
                           % names_by_link.get(link - 1, "the forward link"))
        schema[name.lower()] = {
            "technical_name": name,
            "oid": row.one("attributeID"),
            "syntax_oid": key[0],
            "value_type": vtype,
            "value_format": fmt,
            "single_valued": row.bool("isSingleValued"),
            "min": row.int("rangeLower"),
            "max": row.int("rangeUpper"),
            "indexed": bool((row.int("searchFlags") or 0) & 1),
            "_blocked": blocked,
        }
    return schema


def ad_classes(conn, root, names):
    """Mandatory attributes and RDN attribute for a set of classes, with inheritance."""
    base = root.one("schemaNamingContext")
    must, rdn, seen, queue = set(), None, set(), list(names)
    while queue:
        name = queue.pop()
        if name.lower() in seen:
            continue
        seen.add(name.lower())
        rows, _ = search(conn, base, "(&(objectClass=classSchema)(lDAPDisplayName=%s))" % escape_filter_chars(name),
                         attrs=["mustContain", "systemMustContain", "subClassOf", "auxiliaryClass",
                                "systemAuxiliaryClass", "rDNAttID"])
        for row in rows:
            must |= {a.lower() for a in row.all("mustContain") + row.all("systemMustContain")}
            if name.lower() == names[-1].lower():
                rdn = row.one("rDNAttID")
            queue += row.all("subClassOf") + row.all("auxiliaryClass") + row.all("systemAuxiliaryClass")
    return must, rdn


def rfc_schema(server_schema):
    schema = {}
    types = server_schema.attribute_types

    def inherited(attr, field, depth=0):
        value = getattr(attr, field)
        if value or depth > 10 or not attr.superior:
            return value
        parent = attr.superior[0] if isinstance(attr.superior, (list, tuple)) else attr.superior
        return inherited(types[parent], field, depth + 1) if parent in types else None

    for oid in types:
        attr = types[oid]
        names = attr.name or [attr.oid]
        syntax = inherited(attr, "syntax")
        vtype, fmt = RFC_SYNTAX.get(syntax, ("unknown", "Unknown syntax"))
        blocked = []
        if attr.no_user_modification:
            blocked.append("no_user_modification: only the server can set it")
        if attr.collective:
            blocked.append("collective: set on the subtree, not on the user")
        upper = inherited(attr, "min_length")  # the {n} after the syntax OID
        item = {
            "technical_name": names[0],
            "aliases": list(names[1:]),
            "oid": attr.oid,
            "syntax_oid": syntax,
            "value_type": vtype,
            "value_format": fmt,
            "single_valued": bool(attr.single_value),
            "min": None,
            "max": int(upper) if upper else None,
            "indexed": None,
            "_blocked": blocked,
            "_operational": attr.usage not in (None, "userApplications", "User"),
        }
        for name in names:
            schema[name.lower()] = item
    return schema


def rfc_classes(server_schema, names):
    must, may, seen, queue = set(), set(), set(), list(names)
    while queue:
        name = queue.pop()
        if name.lower() in seen or name not in server_schema.object_classes:
            continue
        seen.add(name.lower())
        cls = server_schema.object_classes[name]
        must |= {a.lower() for a in cls.must_contain or []}
        may |= {a.lower() for a in cls.may_contain or []}
        sup = cls.superior or []
        queue += list(sup) if isinstance(sup, (list, tuple)) else [sup]
    return must, may


# --------------------------------------------------------------------------
# Rights
# --------------------------------------------------------------------------

def user_filter(args, kind):
    if args.user_filter:
        return args.user_filter
    if kind == "active_directory":
        # Built-in accounts (Administrator, krbtgt, Guest) have their own ACLs.
        return "(&(objectCategory=person)(objectClass=user)(!(isCriticalSystemObject=TRUE)))"
    return "(|(objectClass=inetOrgPerson)(objectClass=posixAccount)(objectClass=person))"


def is_own_entry(entry, bind_dn, whoami):
    """The service account often has extra rights on itself, which would mislead."""
    ids = {(bind_dn or "").lower(), (whoami or "").split(":", 1)[-1].split("\\")[-1].lower()} - {""}
    own = {entry.dn.lower(), (entry.one("sAMAccountName") or "").lower(),
           (entry.one("userPrincipalName") or "").lower()} - {""}
    return bool(ids & own)


def pick_users(conn, args, base, kind, whoami):
    """The entries on which rights are measured."""
    if args.target:
        dns = args.target
    else:
        flt = user_filter(args, kind)
        # Look at more entries than needed, then take turns between containers,
        # because rights are usually delegated per OU.
        found, err = search(conn, base, flt, attrs=["sAMAccountName", "userPrincipalName"], limit=max(args.sample * 40, 1000))
        if not found:
            raise DiscoveryError("No users found under '%s' with filter %s (%s)" % (base, flt, err or "no error"))
        found = [e for e in found if not is_own_entry(e, args.bind_dn, whoami)] or found
        if err:
            log("  note: user search stopped early: %s" % err)
        by_parent = {}
        for entry in found:
            by_parent.setdefault(parent_dn(entry.dn).lower(), []).append(entry.dn)
        dns, groups = [], list(by_parent.values())
        while groups and len(dns) < args.sample:
            for group in groups:
                if len(dns) < args.sample:
                    dns.append(group.pop(0))
            groups = [g for g in groups if g]
    users = []
    for dn in dns:
        entry, err = read(conn, dn, [ALL_ATTRIBUTES])
        if entry:
            users.append(entry)
        elif args.target:
            raise DiscoveryError("Cannot read --target %s: %s" % (dn, err or "not found"))
    if not users:
        raise DiscoveryError("Users were found but none could be read.")
    return users


def parent_dn(dn):
    i = 0
    while i < len(dn):
        if dn[i] == "\\":
            i += 2
            continue
        if dn[i] == ",":
            return dn[i + 1:]
        i += 1
    return ""


def ad_rights(conn, users):
    """AD computes effective rights for the bound account by itself."""
    rows = []
    for user in users:
        entry, err = read(conn, user.dn, ["allowedAttributes", "allowedAttributesEffective"])
        allowed = {a.lower() for a in entry.all("allowedAttributes")} if entry else set()
        # AD omits allowedAttributesEffective when nothing is writable, but
        # allowedAttributes is always there. If both are missing we know nothing.
        rows.append({"dn": user.dn, "known": bool(allowed), "allowed": allowed, "error": err,
                     "writable": {a.lower() for a in entry.all("allowedAttributesEffective")} if entry else set(),
                     "protected": user.one("adminCount") == "1"})
    return rows


def ds389_rights(conn, users, bind_dn):
    """389-DS 'get effective rights' control: r,s,c read; w,o write/obliterate."""
    who = ("dn:" + bind_dn).encode() if bind_dn else b"dn:"
    rows = []
    for user in users:
        entry, err = read(conn, user.dn, ["*"], controls=[(OID_EFFECTIVE_RIGHTS, True, who)])
        writable, known = set(), False
        for part in (entry.one("attributeLevelRights") or "").split(",") if entry else []:
            name, _, flags = part.strip().partition(":")
            if flags:
                known = True
                if "w" in flags:
                    writable.add(name.lower())
        rows.append({"dn": user.dn, "known": known, "writable": writable, "protected": False, "error": err,
                     "allowed": None, "entry_rights": entry.one("entryLevelRights") if entry else None})
    return rows


def ad_container_rights(conn, users):
    out = []
    for dn in sorted({parent_dn(u.dn) for u in users}):
        entry, err = read(conn, dn, ["allowedChildClasses", "allowedChildClassesEffective"])
        known = bool(entry and entry.all("allowedChildClasses"))
        classes = entry.all("allowedChildClassesEffective") if entry else []
        out.append({"container": dn,
                    "create_user": ("yes" if "user" in [c.lower() for c in classes] else "no") if known else "unknown",
                    "creatable_classes_count": len(classes), "error": err})
    return out


# --------------------------------------------------------------------------
# Report
# --------------------------------------------------------------------------

def attribute_report(name, meta, users, rights, must, rdn):
    item = {k: v for k, v in meta.items() if not k.startswith("_")}
    key = name.lower()
    blocked = list(meta["_blocked"])
    mandatory = key in must
    names = {key, meta["technical_name"].lower()} | {a.lower() for a in meta.get("aliases", [])}
    is_rdn = any(u.dn.split("=", 1)[0].strip().lower() in names for u in users) or (rdn or "").lower() in names
    if is_rdn:
        blocked.append("rdn: part of the entry's DN; changed with a rename (modifyDN), not a modify")
    known = [r for r in rights if r["known"] and (r["allowed"] is None or key in r["allowed"])]
    yes = [r for r in known if names & r["writable"]]
    reasons = []
    if blocked:
        writable, reasons = "no", blocked
    elif not known:
        writable = "unknown"
        reasons = ["The server did not report this account's rights. Use --verify-write to test."]
    elif len(yes) == len(known):
        writable = "yes"
    elif yes:
        writable = "partial"
        reasons = ["The account may write it on %d of %d sampled users; see rights_by_user." % (len(yes), len(known))]
    else:
        writable, reasons = "no", ["access_denied: the account has no write permission on the sampled users"]
    # What the schema allows, limited by what the account may do.
    ops = {
        "set": writable,
        "add_value": writable if not meta["single_valued"] else "no",
        "clear": writable if not mandatory else "no",
    }
    item.update({
        "mandatory": mandatory,
        "writable": writable,
        "operations": ops,
        "reasons": reasons,
        "sampled_users_writable": len(yes) if known else None,
        "sampled_users_checked": len(known),
        "sampled_users_with_value": sum(1 for u in users if any(n in u.raw for n in names)),
    })
    if key in SPECIAL:
        item["warning"] = SPECIAL[key]
    return item


def odoo_mapping(attributes, matching_only=("login",)):
    by_name = {a["technical_name"].lower(): a for a in attributes}
    for attr in attributes:
        for alias in attr.get("aliases", []):
            by_name.setdefault(alias.lower(), attr)
    rows = []
    for model, field, label, candidates, conversion in ODOO_MAP:
        attr = next((by_name[c.lower()] for c in candidates if c.lower() in by_name), None)
        rows.append({
            "odoo_model": model, "odoo_field": field, "label": label,
            "ldap_attribute": attr["technical_name"] if attr else None,
            "conversion": conversion,
            "writable": attr["writable"] if attr else "no",
            "value_type": attr["value_type"] if attr else None,
            "max": attr["max"] if attr else None,
            "single_valued": attr["single_valued"] if attr else None,
            "use": "match_only" if field in matching_only else "sync",
            "note": None if attr else "None of %s exists for these users" % ", ".join(candidates),
        })
    return rows


def apply_live_results(attributes, results):
    """Replace 'unknown' with what the live test proved. Rights reported by the
    server for the whole sample are kept; one user cannot overrule them."""
    for attr in attributes:
        test = results.get(attr["technical_name"])
        if not test or test["result"] == "skipped":
            continue
        attr["live_test"] = test["result"]
        if attr["writable"] != "unknown":
            continue
        verdict = "yes" if test["result"] == "success" else "no"
        attr["writable"] = verdict
        attr["operations"] = {op: verdict if v == "unknown" else v for op, v in attr["operations"].items()}
        attr["reasons"] = ["live_test: %s on the test user only%s" % (
            test["result"], " (%s)" % test["error"] if test["error"] else "")]


def manager_report(attributes, server, verify):
    attr = next((a for a in attributes if a["technical_name"].lower() == "manager"), None)
    out = {"ldap_attribute": attr["technical_name"] if attr else None, "ready": "no", "blockers": []}
    if not attr:
        out["blockers"].append("These users have no 'manager' attribute in the schema. "
                               "On OpenLDAP the entries need the inetOrgPerson object class.")
        return out
    state, tested = attr["writable"], (verify or {}).get("manager", {}).get("result")
    if tested == "success" and attr["reasons"][:1] and attr["reasons"][0].startswith("live_test"):
        out["note"] = "Proven on the test user only. Other users may have different access rules."
    if tested == "failed":
        state = "no"
        out["blockers"].append("The live write test failed: %s" % verify["manager"].get("error"))
    if server["read_only_server"]:
        state = "no"
        out["blockers"].append("This is a read-only endpoint (global catalog or RODC). Use a writable server.")
    if state in ("no", "partial", "unknown"):
        out["blockers"] += attr["reasons"]
    if server["transport"] == "plain":
        out["blockers"].append("The connection was not encrypted. Use LDAPS or StartTLS from Odoo.")
        state = "partial" if state == "yes" else state
    out.update({
        "ready": state,
        "write_on": "the employee's entry (not the manager's)",
        "value": "full DN of the manager's entry",
        "assign": {"operation": "MODIFY_REPLACE", "attribute": "manager", "values": ["<manager DN>"]},
        "remove": {"operation": "MODIFY_REPLACE", "attribute": "manager", "values": []},
        "read_only_reverse_attribute": "directReports" if server["type"] == "active_directory" else None,
    })
    return out


# --------------------------------------------------------------------------
# Live test (opt-in; the only code that writes)
# --------------------------------------------------------------------------

def modify(conn, dn, attr, values):
    conn.modify(dn, {attr: [(MODIFY_REPLACE, values)]})
    return None if conn.result["result"] == 0 else describe(conn.result)


def verify_writes(conn, user_dn, manager_dn, names):
    """Write each mapped attribute's current value back unchanged, then set and
    restore the manager. Values never appear in the report."""
    out = {"test_user": user_dn, "test_manager": manager_dn, "attributes": {}}
    user, err = read(conn, user_dn, [ALL_ATTRIBUTES])
    if not user:
        raise DiscoveryError("Cannot read --test-user: %s" % (err or "not found"))
    boss, err = read(conn, manager_dn, ["1.1"])
    if not boss:
        raise DiscoveryError("Cannot read --test-manager: %s" % (err or "not found"))
    for name in names:
        values = user.raw.get(name.lower())
        if not values:
            out["attributes"][name] = {"result": "skipped", "error": "no value on the test user"}
            continue
        err = modify(conn, user_dn, name, values)
        out["attributes"][name] = {"result": "failed" if err else "success", "error": err}

    original = user.raw.get("manager", [])
    step = {"result": "failed", "error": None, "restored": None}
    out["manager"] = step
    if [text(v).lower() for v in original] == [boss.dn.lower()]:
        raise DiscoveryError("--test-manager is already the manager of --test-user; choose another person.")
    try:
        step["error"] = modify(conn, user_dn, "manager", [boss.dn])
        if not step["error"]:
            now, err = read(conn, user_dn, ["manager"])
            if now and [v.lower() for v in now.all("manager")] == [boss.dn.lower()]:
                step["result"] = "success"
            else:
                step["error"] = "The write was accepted but the new value was not read back (%s)" % (err or "mismatch")
    except LDAPException as exc:
        step["error"] = str(exc)
    finally:
        # Compare with the directory rather than trusting the steps above: after
        # a timeout the change may or may not have been applied.
        try:
            now, _ = read(conn, user_dn, ["manager"])
            if now and sorted(now.raw.get("manager", [])) == sorted(original):
                step["restored"] = True
            else:
                err = modify(conn, user_dn, "manager", original)
                now, _ = read(conn, user_dn, ["manager"])
                step["restored"] = bool(not err and now and sorted(now.raw.get("manager", [])) == sorted(original))
        except LDAPException:
            step["restored"] = False
        if not step["restored"]:
            log("\n*** WARNING: the manager of %s was NOT restored. Set it back by hand to: %s ***\n"
                % (user_dn, ", ".join(text(v) for v in original) or "(empty)"))
    return out


# --------------------------------------------------------------------------
# Main
# --------------------------------------------------------------------------

def parse_args(argv):
    p = argparse.ArgumentParser(
        description="Discover LDAP attribute names, limits and write rights for an Odoo integration.",
        epilog="The password is read from LDAP_BIND_PASSWORD, --password-file or a prompt; never from the command line.")
    p.add_argument("--host", required=True, help="LDAP server host name")
    p.add_argument("--port", type=int, help="default 636 for LDAPS, 389 otherwise")
    p.add_argument("--bind-dn", help="service account: DN, or user@domain on Active Directory")
    p.add_argument("--password-file", help="file containing only the password")
    p.add_argument("--base-dn", help="where the users are; default: the server's own naming context")
    p.add_argument("--user-filter", help="LDAP filter for users")
    p.add_argument("--sample", type=int, default=25, help="users to check rights on, spread over the OUs (default 25)")
    p.add_argument("--target", action="append", metavar="DN", help="check this user instead of a sample; repeatable")
    p.add_argument("--output", default="ldap_discovery.json")
    p.add_argument("--timeout", type=int, default=30, help="seconds (default 30)")
    t = p.add_argument_group("encryption (LDAPS with certificate check by default)")
    t.add_argument("--starttls", action="store_true", help="StartTLS on the plain port")
    t.add_argument("--ca-file", help="PEM file of your internal CA")
    t.add_argument("--insecure-skip-verify", action="store_true", help="do not check the server certificate")
    t.add_argument("--no-tls", action="store_true", help="no encryption: the password crosses the network in clear")
    w = p.add_argument_group("live write test (changes the directory briefly)")
    w.add_argument("--verify-write", action="store_true",
                   help="set and restore the manager of --test-user, and rewrite its mapped values unchanged")
    w.add_argument("--test-user", metavar="DN")
    w.add_argument("--test-manager", metavar="DN")
    args = p.parse_args(argv)
    if args.no_tls and args.starttls:
        p.error("--no-tls and --starttls exclude each other")
    if args.verify_write and not (args.test_user and args.test_manager):
        p.error("--verify-write needs --test-user and --test-manager")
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
        password = os.environ.get("LDAP_BIND_PASSWORD") or getpass.getpass("Password for %s: " % args.bind_dn)
    if not password:
        # An empty password makes many servers bind anonymously and report success.
        raise DiscoveryError("The password is empty.")
    return password


def write_private(path, data):
    """The report maps the directory, so only the current user may read it."""
    tmp = path + ".tmp"
    if os.path.exists(tmp):
        os.unlink(tmp)
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2, ensure_ascii=False)
        fh.write("\n")
    os.replace(tmp, path)


def run(args):
    if args.no_tls:
        log("WARNING: no encryption; the password is sent in clear text.")
    elif args.insecure_skip_verify:
        log("WARNING: the server certificate is not checked.")
    conn, port = connect(args, get_password(args))
    log("Connected to %s:%s" % (args.host, port))
    root, server = discover_server(conn, args, port)
    kind = server["type"]
    log("Server type: %s" % kind)

    base = args.base_dn or root.one("defaultNamingContext") or root.one("namingContexts")
    if not base:
        raise DiscoveryError("The server does not announce a base DN; pass --base-dn.")
    if conn.extend.standard and "1.3.6.1.4.1.4203.1.11.3" in server["supported_extensions"]:
        try:
            whoami = conn.extend.standard.who_am_i()
        except LDAPException:
            whoami = None
    else:
        whoami = None

    limits = discover_limits(conn, root, kind)
    users = pick_users(conn, args, base, kind, whoami)
    log("Checking rights on %d user(s)" % len(users))
    classes = list(dict.fromkeys(c for u in users for c in u.all("objectClass")))

    if kind == "active_directory":
        schema = ad_schema(conn, root)
        must, rdn = ad_classes(conn, root, classes)
        rights = ad_rights(conn, users)
        names = set().union(*(r["allowed"] for r in rights)) & set(schema)
        if not names:  # rights unreadable: fall back to what the users carry
            names = {n for u in users for n in u.raw if n in schema}
        method = "allowedAttributesEffective (calculated by Active Directory for this account)"
    else:
        conn.server.get_info = SCHEMA
        conn.server.get_info_from_server(conn)
        if not conn.server.schema:
            raise DiscoveryError("The server does not let this account read the schema.")
        schema = rfc_schema(conn.server.schema)
        must, may = rfc_classes(conn.server.schema, classes)
        rdn = None
        names = {n for n in must | may | {k for u in users for k in u.raw} if n in schema}
        # The same attribute can appear under two names (cn / commonName).
        names = {schema[n]["technical_name"].lower() for n in names}
        must = {schema[n]["technical_name"].lower() for n in must if n in schema}
        if kind == "389ds":
            rights = ds389_rights(conn, users, args.bind_dn)
            method = "Get Effective Rights control"
        else:
            rights = [{"dn": u.dn, "known": False, "writable": set(), "allowed": None,
                       "protected": False, "error": None} for u in users]
            method = "none: this server type does not report effective rights; use --verify-write"

    attributes = [attribute_report(n, schema[n], users, rights, must, rdn) for n in sorted(names)]
    mapping = odoo_mapping(attributes)

    verify = None
    if args.verify_write:
        log("Live write test on %s" % args.test_user)
        blocked_by_schema = {a["technical_name"] for a in attributes
                             if a["writable"] == "no" and not a["reasons"][0].startswith("access_denied")}
        test_names = [r["ldap_attribute"] for r in mapping
                      if r["ldap_attribute"] and r["use"] == "sync" and r["odoo_field"] != "parent_id"
                      and r["ldap_attribute"] not in blocked_by_schema]
        verify = verify_writes(conn, args.test_user, args.test_manager, test_names)
        results = dict(verify["attributes"], manager=verify["manager"])
        for row in mapping:
            row["live_test"] = results.get(row["ldap_attribute"], {}).get("result", "not_tested")
        apply_live_results(attributes, results)
        verdicts = {a["technical_name"]: a["writable"] for a in attributes}
        for row in mapping:
            row["writable"] = verdicts.get(row["ldap_attribute"], row["writable"])

    entry_ops = {
        "modify_attributes": "see attributes[].operations",
        "create_user": ad_container_rights(conn, users) if kind == "active_directory" else "unknown",
        "delete_user": "not_checked",
        "move_user": "not_checked",
        "rename_user": "not_checked",
        "reset_password": "not_checked",
    }
    if kind == "389ds":
        entry_ops["entry_level_rights"] = {
            "legend": "v=view a=add d=delete n=rename",
            "by_user": {r["dn"]: r["entry_rights"] for r in rights}}

    def group(state):
        return [a["technical_name"] for a in attributes if a["writable"] == state]

    report = {
        "report": {
            "tool": "ldap_discovery", "version": VERSION,
            "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "bound_as": args.bind_dn or "anonymous", "server_sees_account_as": whoami, "base_dn": base,
            "rights_method": method,
            "live_write_test": bool(verify),
            "legend": {"yes": "writable on every sampled user", "partial": "writable on some sampled users",
                       "no": "not writable, see reasons", "unknown": "the server does not tell; needs a live test",
                       "set": "replace the value", "add_value": "add one more value", "clear": "remove the attribute",
                       "min/max": "text length or numeric range from the schema; null = no limit published"},
        },
        "manager_sync": manager_report(attributes, server, verify),
        "odoo_mapping": mapping,
        "summary": {s: group(s) for s in ("yes", "partial", "unknown", "no")},
        "server": server,
        "limits": limits,
        "user_object_classes": classes,
        "entry_operations": entry_ops,
        "rights_by_user": [{
            "dn": r["dn"], "rights_known": r["known"], "writable_count": len(r["writable"]) if r["known"] else None,
            "manager_writable": ("manager" in r["writable"]) if r["known"] else None,
            "protected_admin_account": r["protected"], "error": r["error"]} for r in rights],
        "live_write_test": verify,
        "attributes": attributes,
    }
    write_private(args.output, report)
    conn.unbind()

    log("\nWritable: %d  partly: %d  unknown: %d  not writable: %d" % tuple(
        len(report["summary"][s]) for s in ("yes", "partial", "unknown", "no")))
    log("Manager sync ready: %s" % report["manager_sync"]["ready"])
    for blocker in report["manager_sync"]["blockers"]:
        log("  - " + blocker)
    log("Report: %s" % os.path.abspath(args.output))
    if verify and (verify["manager"]["result"] != "success" or not verify["manager"]["restored"]):
        return EXIT_VERIFY_FAILED
    return EXIT_OK


def main(argv=None):
    args = parse_args(argv)
    try:
        return run(args)
    except (DiscoveryError, LDAPException, OSError) as exc:
        log("ERROR: %s" % exc)
        return EXIT_ERROR
    except KeyboardInterrupt:
        log("Cancelled.")
        return EXIT_ERROR


if __name__ == "__main__":
    sys.exit(main())
