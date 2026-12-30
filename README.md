<div align="center">

# LDAP Mapper

**Find out which LDAP or Active Directory fields Odoo can write, without exposing any directory data.**

![Python 3.8+](https://img.shields.io/badge/python-3.8%2B-3776AB?logo=python&logoColor=white)
![Works offline](https://img.shields.io/badge/works-offline-2E7D32)
![No personal data](https://img.shields.io/badge/report-no%20personal%20data-2E7D32)
![License: MIT](https://img.shields.io/badge/license-MIT-blue)

</div>

LDAP Mapper connects with the account Odoo will use, tests what that account can write, and saves a small JSON report: field names, types, limits and allowed operations.

## Quick start

Nothing to install. The libraries are bundled in `vendor/`, so it runs on an airgapped server with Python 3.8 or newer. Use **Code → Download ZIP**, copy it over, unpack, and run:

```bash
python3 ldap_discovery.py \
  --host dc1.example.com \
  --bind-dn odoo.svc@example.com \
  --ca-file company-ca.pem
```

It asks for the password and creates `ldap_discovery.json`.

> [!IMPORTANT]
> Use the **same account Odoo will use**. The report describes that account's rights.

## Privacy

| The report contains | Never in the report or on screen |
|---|---|
| Field names from the schema | User names, DNs, OUs |
| Types and limits | Any field value |
| Allowed operations | Host, domain or account names |
| Fixed reason codes | Passwords or password policy |
| Server type, such as `openldap` | Raw server messages |

- User DNs are used in memory and then dropped. A field's value is read only to confirm that a test left it unchanged.
- Before saving, a final check blocks any report that contains a DN or an email address.
- The report is readable only by the user who ran the tool (Linux).

If your organisation added custom fields to the schema, their names do appear, because listing field names is the purpose of the tool.

## The report

```json
{
  "server_type": "active_directory",
  "tests": "done",
  "manager_sync": { "ready": true, "problems": [] },
  "odoo_mapping": [
    { "odoo_field": "hr.employee.parent_id", "ldap_field": "manager", "writable": "yes", "max_length": null }
  ],
  "writable_fields": [
    {
      "name": "title",
      "type": "text",
      "max_length": 128,
      "limit_source": "tested",
      "writable": "yes",
      "operations": ["set", "clear"],
      "accepts_arabic": true,
      "length_unit": "characters"
    }
  ],
  "other_fields": [
    { "name": "directReports", "writable": "no", "reason": "written_from_other_side:manager" }
  ]
}
```

**`writable`**: `yes` · `some_users` (run once per OU with `--base-dn` to find where access is missing) · `no` · `unknown`

**`operations`**: `set` replaces the value · `add` adds another value · `clear` empties the field

**`max_length`**: `null` means no limit was found or published. `limit_source` says whether the number was `tested` or comes from the `schema`.

| Reason | Meaning |
|---|---|
| `no_permission` | An administrator can grant access |
| `server_managed` | Only the server sets it |
| `written_from_other_side:X` | Write field `X` on the other person's entry |
| `rename_only` | Part of the entry's name; needs a rename |
| `not_determined` | Not tested, or the result was unclear |
| `test_value_rejected` | The server refused the test value |

`odoo_mapping` is a suggestion based on standard Odoo field names. The tool does not connect to Odoo.

## How limits are tested

LDAP applies a modify request completely or not at all. Each test sets a value and then does something that always fails, so the server judges the value and discards everything. The field is read back each time. If a server ever keeps a test value, the tool restores the original and stops.

If restoring fails too, the original value is saved in `ldap_discovery_recovery.json`, a private file. This is the only case where directory data is written to disk. Delete the file once you have repaired the entry.

Passwords, login names, account status and security fields are never tested.

> [!NOTE]
> Tests run on real users, chosen automatically. Nothing is kept, but refused requests can appear in the server's logs, so tell your directory team first. Use `--read-only` to skip the tests.

## Assigning managers from Odoo

Odoo's built-in `auth_ldap` module only handles login. Writing back needs a custom module that sets `manager` on the **employee's** entry to the manager's full DN:

```python
from ldap3 import MODIFY_REPLACE

conn.modify(employee_dn, {"manager": [(MODIFY_REPLACE, [manager_dn])]})  # assign
conn.modify(employee_dn, {"manager": [(MODIFY_REPLACE, [])]})            # remove
```

- Match people by a stable ID (`objectGUID` or `entryUUID`), because DNs change.
- Check for loops in Odoo; the server accepts them.
- Ask for write access to the needed fields only, never a domain administrator.

## Options

| Option | Purpose |
|---|---|
| `--host`, `--port` | Server. Default port `636`, or `389` without LDAPS |
| `--bind-dn` | Service account: DN or `user@domain` |
| `--password-file` | File with the password, or set `LDAP_BIND_PASSWORD` |
| `--base-dn`, `--user-filter` | Which users to look at |
| `--sample` | Users to check, spread over the OUs. Default `25` |
| `--read-only` | Send no test requests |
| `--output`, `--timeout` | Report path, and seconds to wait |
| `--ca-file` | Your internal CA, PEM |
| `--starttls` | StartTLS instead of LDAPS |
| `--insecure-skip-verify`, `--no-tls` | Unsafe; for testing only |

**Exit codes:** `0` done · `1` error or incomplete · `2` the server kept a test value, or wrong options

## Tested with

Samba Active Directory and OpenLDAP. Not yet tested on Windows Server, 389 Directory Server or FreeIPA.

Unit tests: `python3 -m unittest discover tests`

## License

[MIT](LICENSE). Bundled and unmodified: [ldap3](https://github.com/cannatag/ldap3) 2.9.1 (LGPL-3.0) and [pyasn1](https://github.com/pyasn1/pyasn1) 0.6.5 (BSD-2-Clause). Their licenses are in `vendor/*.dist-info`.
