# Proxy activity and audit logs

Open **Logs & audit** on the node you want to inspect. In **Proxy activity**,
choose **View credential history** on a row with a verified credential ID.
The **Audit log** shows changes and password reads for that ID, including
retained changes from before the [schema 32 upgrade](backup-recovery.md#management-data-format).

## Read a proxy decision

The management process keeps up to 128 recent decisions in memory, newest
first. Restart clears the list. Busy workers may skip an entry instead of
waiting for the cache. An incomplete list cannot establish how many attempts
occurred or whether a quiet period had no traffic.

- A TLS or protocol handshake can fail before a request exists. A request for
  authentication is distinct from rejection of supplied credentials.
- A verified user or credential ID can appear even if the upstream connection
  failed. An established connection says nothing about later payload delivery.
- The source IP is the direct peer. Several people may share one IP. Never
  attribute an earlier failure to the next successful user at that address.

The activity list includes the listener port, protocol, outcome and, when
available, HTTP status and target port. It omits full destinations, URLs,
request headers and content. Proxy decisions do not enter management SQLite.

## Interpret an audit entry

The audit reads retained SQLite records on this node. Policy and endpoint
changes record the saved revision. Check [runtime state](operations.md#pause-new-proxy-operations)
for activation. A service receipt records the desired enabled state and the
last known application result for that operation. Even `applied` describes
that operation at the time.

| Source | What the record identifies |
| --- | --- |
| `administrator` | A local administrator ID. A read through a registered target also identifies the target node. |
| `controller` | The authenticated controller node and its ownership epoch. A source administrator ID appears only when the controller supplied it. |
| `automation` | The automation principal and key generation that authorized a policy edit. |
| `local_operator` | An operation authorized by local file access, such as resetting a password, enrolling a peer or rotating an automation key. |
| `unauthenticated` | A failed login verification with the direct peer IP and no asserted identity. |

Sign-in records cover issued sessions and rejected credential checks. They
exclude malformed requests, rate limits and session probes. If the login
audit write fails, the server warns and keeps the authentication decision.
An explicit password read records the credential ID and generation before
returning a password. A failed audit write withholds the password. A record
can survive a disconnected client. On a delegated read the serving node knows
the controller, while the requesting node knows the administrator.

Login and password-read events share a 16,384-row limit. Other audit tables
each retain up to 16,384 rows. The managed service retains 256 operations.
Older rows can expire independently. The audit omits passwords, submitted
login names, tokens, cookies and configuration contents. Treat IPs, identifiers
and backups as private operational data.

## Query from the management API

Use a local administrator session on the management HTTPS listener. Both
reads return `{items, truncated}` with `Cache-Control: no-store`. Missing or
expired sessions and automation credentials receive HTTP 403. Neither route
accepts a remote node selector. Export the types with `vproxy manage api-spec`.

| Request | Result |
| --- | --- |
| `GET /api/v1/logs/access` | Recent in-process decisions. `truncated` means at least one decision was skipped or evicted since startup. No query parameters. |
| `GET /api/v1/logs/audit` | Up to 128 matching records. `truncated` means more matches remain in the retained tables. |
| `GET /api/v1/logs/audit?resource_id=AAAAAAAAAAAAAAAAAAAAAA` | Replace the example with a complete resource ID, such as the activity row's `credential_id`. |
| `GET /api/v1/logs/audit?policy_revision=42` | Look up one retained policy change by its original revision. |

Both audit filters are exact. Combining them requires both to match. Invalid,
duplicate or unknown parameters return HTTP 400. Audit records sort by
decreasing time, then by table and descending table sequence. Undated records
come last. Compare `sequence` only within its original table. Times are Unix
milliseconds encoded as decimal strings or `null` when unavailable. Revisions
and sequences are decimal strings too.

## Check the system journal

When systemd captures the process log, an authorized operator can inspect
earlier `proxy access` messages. For a [generated user service](operations.md#run-management-as-a-linux-user-service),
replace the example unit with the reported `unit_file`.

```sh
journalctl --user -u vproxy-management-NODE_ID.service --since '15 minutes ago' \
  --no-pager --grep 'proxy access'
```

For a system service, omit `--user` and use the installed unit name. Access
depends on [journal permissions](https://www.freedesktop.org/software/systemd/man/latest/journalctl.html).
The Web API never opens the journal. It needs no system journal privileges.

Proxy decisions use INFO-level tracing. Log filters, rate limits, rotation,
disk limits and volatile storage can all shorten coverage. Check
[journald.conf](https://www.freedesktop.org/software/systemd/man/latest/journald.conf.html)
for storage, retention and rate limits. Other process messages may contain
additional diagnostics. Review and redact exports before sharing them.
