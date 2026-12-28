<div align="center">

# LDAP Mapper

**Find out exactly what your service account can write to LDAP or Active Directory, before you build the Odoo sync.**

![Python 3.8+](https://img.shields.io/badge/python-3.8%2B-3776AB?logo=python&logoColor=white)
![Works offline](https://img.shields.io/badge/works-offline-2E7D32)
![Automatic limit tests](https://img.shields.io/badge/limit%20tests-automatic-2E7D32)
![License: MIT](https://img.shields.io/badge/license-MIT-blue)

</div>

LDAP Mapper connects with the account Odoo will use and writes one JSON file containing:

- the **technical name** of every user attribute, its type, format and length limits
- **what can and cannot be written**, with the reason
- the **real limits**, tested automatically against your server
- the **operations** allowed on each attribute: set, add a value, clear
- a proposed **Odoo field → LDAP attribute** mapping
- a direct answer to **"can Odoo assign managers?"**

## Contents

- [Quick start](#quick-start)
- [Install on an airgapped server](#install-on-an-airgapped-server)
- [Usage](#usage)
- [Reading the report](#reading-the-report)
- [How the automatic tests work](#how-the-automatic-tests-work)
- [Assigning managers from Odoo](#assigning-managers-from-odoo)
- [Server support](#server-support)
- [Security](#security)
- [Troubleshooting](#troubleshooting)

## Quick start

```bash
python3 ldap_discovery.py \
  --host dc1.example.com \
  --bind-dn odoo.svc@example.com \
  --ca-file company-ca.pem
```

It asks for the password, tests the limits by itself and creates `ldap_discovery.json`. There are no test users to prepare and no test values to write.

> [!IMPORTANT]
> Bind with the **same account Odoo will use**. The report describes that account's rights. An administrator would see almost everything as writable.

## Install on an airgapped server

There is nothing to install. The two libraries it needs are pure Python and already in `vendor/`, so `pip` and internet access are not required. You only need Python 3.8 or newer.

1. On a connected machine, choose **Code → Download ZIP** on this page.
2. Copy the ZIP to the server.
3. Unpack and check it:

   ```bash
   python3 -m zipfile -e ldap-mapper-main.zip .
   cd ldap-mapper-main
   python3 ldap_discovery.py --help
   ```

## Usage

| Option | Purpose |
|---|---|
| `--host` | Server name. Use the name that is in its certificate. |
| `--port` | Default `636`, or `389` with `--starttls` or `--no-tls` |
| `--bind-dn` | Service account: a DN, or `user@domain` on Active Directory |
| `--password-file` | File holding only the password |
| `--base-dn` | Where your users are. Default: the server's own base |
| `--user-filter` | LDAP filter that selects users |
| `--sample` | How many users to check, spread over the OUs. Default `25` |
| `--target` | Check one specific user DN instead. Repeatable |
| `--output` | Report path. Default `ldap_discovery.json` |
| `--timeout` | Seconds. Default `30` |
| `--read-only` | Skip the automatic tests and send no modify requests |
| `--ca-file` | Your internal CA, in PEM format |
| `--starttls` | Use StartTLS instead of LDAPS |
| `--insecure-skip-verify` | Do not check the certificate. Testing only |
| `--no-tls` | No encryption. The password is sent in clear text |

For unattended runs, set the password in `LDAP_BIND_PASSWORD` or use `--password-file`. It is deliberately not accepted on the command line, where other users could see it.

**Exit codes:** `0` report written · `1` error · `2` report written, but testing stopped because the server kept a test value (wrong options also return `2`)

<details>
<summary><b>More examples</b></summary>

Only the OU that Odoo manages:

```bash
python3 ldap_discovery.py --host dc1.example.com --bind-dn odoo.svc@example.com \
  --ca-file company-ca.pem --base-dn "OU=Staff,DC=example,DC=com"
```

OpenLDAP with StartTLS:

```bash
python3 ldap_discovery.py --host ldap.example.com --starttls --ca-file company-ca.pem \
  --bind-dn "cn=odoo,dc=example,dc=com" --base-dn "ou=people,dc=example,dc=com"
```

</details>

## Reading the report

| Section | What it tells you |
|---|---|
| `manager_sync` | Whether managers can be written, how, and what blocks it |
| `odoo_mapping` | Odoo field, LDAP attribute, conversion, limit, writable or not |
| `summary` | Attribute names grouped by `yes`, `partial`, `unknown`, `no` |
| `attributes` | Full detail for every attribute |
| `rights_by_user` | Which sampled users the account can edit |
| `entry_operations` | Whether users can be created, per container |
| `limits` | Page size, multi-value and password limits (Active Directory) |
| `server` | Server type, encryption, supported features |

One entry from `attributes`:

```json
{
  "technical_name": "title",
  "value_type": "string",
  "value_format": "Unicode text (UTF-8)",
  "single_valued": true,
  "min": 1,
  "max": 128,
  "mandatory": false,
  "writable": "partial",
  "operations": { "set": "partial", "add_value": "no", "clear": "partial" },
  "reasons": ["The account may write it on 2 of 3 sampled users; see rights_by_user."],
  "tested": {
    "set": "accepted",
    "clear": "accepted",
    "several_values": "rejected",
    "max_length": 128,
    "longest_accepted": 128,
    "schema_limit_enforced": true,
    "accepts_arabic": true,
    "length_counted_in": "characters"
  }
}
```

### What `writable` means

| Value | Meaning | What to do |
|---|---|---|
| `yes` | Writable on every sampled user | Safe to map |
| `partial` | Writable on some users only | Look at `rights_by_user`; usually an OU without delegation |
| `no` | Not writable | See `reasons` |
| `unknown` | Not determined | The attribute was not tested, or the test was unclear. Ask the administrator |

### Common reasons for `no`

| Reason | Meaning |
|---|---|
| `access_denied` | The attribute can be written, but this account lacks permission. An administrator can grant it. |
| `system_only`, `no_user_modification` | Only the server sets it. Permissions will not help. |
| `constructed` | Calculated by the server, not stored. |
| `back_link` | Written from the other side. For example, `directReports` follows `manager`. |
| `rdn` | Part of the entry's name. Needs a rename, not a modify. |

> [!NOTE]
> `odoo_mapping` is a proposal based on standard Odoo field names. The tool does not connect to Odoo, so review it against your own version and custom fields.

## How the automatic tests work

The published schema is not always the truth: some servers ignore their own limits, and others are stricter. So the tool asks the server directly.

LDAP applies a modify request completely or not at all. Each test uses that rule:

1. **Replace** the attribute with a test value.
2. **Delete** a value that cannot exist. This always fails, so the server discards step 1 too.

If the server objects to step 2, it had accepted the test value. If it objects to step 1, the error says why: too long, wrong format or no permission.

| Tested | Result in `tested` |
|---|---|
| Can the account write it? | `set` |
| Can it be emptied? | `clear` |
| Longest text accepted | `max_length`, or `null` if no limit was found up to `longest_accepted` |
| Is the published limit enforced? | `schema_limit_enforced` |
| Does it accept Arabic text? | `accepts_arabic` |
| Is the limit in characters or bytes? | `length_counted_in` |
| More than one value? | `several_values` |
| Must the manager exist in the directory? | `value_must_exist` |

**Safeguards**

- The value is read back after every test. If a server ever keeps a test value, the tool restores the original, stops testing and says so.
- Passwords, login names, account status and security attributes are never tested.
- `tested` is `null` for attributes the account cannot write or that were skipped.

> [!NOTE]
> The tests run on real users, chosen automatically. Nothing is kept, but refused requests can appear in the server's logs, so tell your directory team before the first run. Use `--read-only` to skip the tests.

## Assigning managers from Odoo

Odoo's built-in LDAP module (`auth_ldap`) only handles **login**. Writing changes back needs a custom module, and this report is its specification.

| | |
|---|---|
| **Odoo field** | `hr.employee.parent_id` |
| **LDAP attribute** | `manager`, on the **employee's** entry |
| **Value** | The full DN of the manager's entry, not a name or an email |
| **Assign** | Replace `manager` with the manager's DN |
| **Remove** | Replace `manager` with an empty list |

```python
from ldap3 import MODIFY_REPLACE

conn.modify(employee_dn, {"manager": [(MODIFY_REPLACE, [manager_dn])]})  # assign
conn.modify(employee_dn, {"manager": [(MODIFY_REPLACE, [])]})            # remove
```

Points to plan for:

- **Matching.** Link each employee to an LDAP entry by a stable ID, such as `objectGUID` in Active Directory or `entryUUID` in OpenLDAP. DNs change when people move or are renamed.
- **Loops.** The server accepts A managing B while B manages A. Check in Odoo.
- **Permissions.** Ask for write access to the needed attributes only, on the OUs Odoo manages. Do not use a domain administrator.

## Server support

| Server | How rights are found | Tested |
|---|---|---|
| Active Directory | Calculated by the server (`allowedAttributesEffective`) | On a Samba AD domain controller, not yet on Windows Server |
| OpenLDAP | Automatic tests on each sampled user | Yes |
| 389 Directory Server, FreeIPA | Get Effective Rights control | Not yet |
| Other LDAPv3 servers | Automatic tests on each sampled user | Not yet |

**Not checked:** deleting, moving and renaming users, and resetting passwords. The report marks these `not_checked`.

**Sampling:** rights are measured on a sample. If permissions differ between OUs, raise `--sample` or run once per OU with `--base-dn`.

## Security

- Encrypted connection with certificate checking by default.
- The password is never written to the report or printed.
- Test values are discarded by the server, and each one is checked by reading back.
- The report contains no attribute values, but it does contain user DNs, which usually include names, and details of your permissions. Treat it as confidential.
- On Linux the report is readable only by the user who ran the tool, and `.gitignore` keeps default-named reports out of Git.

## Troubleshooting

| Message | Fix |
|---|---|
| `certificate verify failed` | Pass your internal CA with `--ca-file` |
| `doesn't match any name in` | Use the host name from the certificate, not the IP address |
| `invalidCredentials` | Check the account and password. On Active Directory, use `user@domain` |
| `strongerAuthRequired` | The server requires encryption. Remove `--no-tls` |
| `No users found` | Set `--base-dn` or `--user-filter` |
| `read-only endpoint` | You are on a global catalog port or a read-only controller. Use a writable server on port 636 |
| `no 'manager' attribute in the schema` | On OpenLDAP, users need the `inetOrgPerson` object class |

## Development

```bash
python3 -m unittest discover tests
```

The tests run offline and need no LDAP server.

## License

[MIT](LICENSE). The bundled libraries are unmodified and keep their own licenses, found in `vendor/*.dist-info`: [ldap3](https://github.com/cannatag/ldap3) 2.9.1 (LGPL-3.0) and [pyasn1](https://github.com/pyasn1/pyasn1) 0.6.5 (BSD-2-Clause).
