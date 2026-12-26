# Proxy activity and audit logs

Open **Logs & audit** on the node you want to inspect. In **Proxy activity**,
choose **View credential history** on a row with a verified credential ID.
The **Audit log** shows changes and password reads for that ID, including
retained changes from before the [schema 32 upgrade](backup-recovery.md#management-data-format).

## Read a proxy decision

On Linux, **Proxy activity** searches the local systemd journal. It can show
earlier runs of the same service while journald retains their entries. Only
decisions tagged with this node's ID are eligible. Earlier releases logged
untagged decisions, which remain available to authorized operators through
[journalctl](#check-the-system-journal) while retained.

To investigate repeated proxy authentication failures, enter the peer's
**Source IP**, select **Invalid credentials**, choose a time range and
select **Search**. Use a custom UTC range to check the minutes before and
after a suspicious request. The list shows up to 128 matches, newest first.
If the results are incomplete, narrow the range or move the end time back.
Include the last displayed millisecond again when several requests share
that time.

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
| `GET /api/v1/logs/access` | Search retained decisions for this service and node. |
| `GET /api/v1/logs/access?source_ip=192.0.2.5&outcome=invalid_credentials&since_unix_ms=1767225600000&until_unix_ms=1767226500000` | Rejected credentials from this peer during the first 15 minutes of January 1, 2026 UTC. |
| `GET /api/v1/logs/audit` | Up to 128 matching records. `truncated` means more matches remain in the retained tables. |
| `GET /api/v1/logs/audit?resource_id=AAAAAAAAAAAAAAAAAAAAAA` | Replace the example with a complete resource ID, such as the activity row's `credential_id`. |
| `GET /api/v1/logs/audit?policy_revision=42` | Look up one retained policy change by its original revision. |

All access filters are optional and must match together. `source_ip` takes one
IPv4 or IPv6 address and `outcome` takes one `AccessOutcome` value. The
journal receipt time determines both ordering and `observed_at_unix_ms`,
which is always a decimal string. Use decimal Unix milliseconds, including
`since_unix_ms` and excluding `until_unix_ms`. Omit either bound to leave
that side open. Empty, inverted or out-of-range intervals return HTTP 400.

The access query applies filters before the 128-row limit. `truncated` is
true if another match exists, a tagged event could not be decoded or the
reader reached its scan budget of 32,768 service entries or five seconds.
For example, to look further back from a row at `1767225600123`, use
`until_unix_ms=1767225600124` to include that millisecond. For more than
128 matches in a single millisecond, filter by peer or outcome or inspect
the journal directly. An empty result covers only readable, retained entries
within the search.

Both audit filters are exact. Combining them requires both to match. Invalid,
duplicate or unknown parameters on either route return HTTP 400. Audit records
sort by decreasing time, then by table and descending table sequence. Undated
records come last. Compare `sequence` only within its original table. Audit
times are Unix milliseconds encoded as decimal strings or `null` when
unavailable. Revisions and sequences are decimal strings too.

## Check the system journal

Run management as a system or user service with standard error sent to the
default local journal. The service account must be able to read its own records.
Vproxy uses the current process and invocation to verify access, then limits
history to the same machine, UID, system unit and, for user services, user
unit. It checks the [trusted journal fields](https://www.freedesktop.org/software/systemd/man/latest/systemd.journal-fields.html)
and the node ID. Clients cannot supply units, file paths or expressions.

Without a readable journal record from the current service, the access API
returns HTTP 503 `access_log_unavailable`. This also applies outside Linux
and when running directly in a terminal. The SQLite audit log and normal
process logging remain available. Vproxy never changes
[journal permissions](https://www.freedesktop.org/software/systemd/man/latest/journalctl.html).
Membership in `systemd-journal` can expose logs from other services.

Check as the service account. For a [generated user service](operations.md#run-management-as-a-linux-user-service),
replace the example unit with the name from `unit_file`.

```sh
journalctl --user -u vproxy-management-NODE_ID.service --since '15 minutes ago' \
  --no-pager --grep 'proxy access'
```

For a system service, omit `--user` and use the installed unit name. Remove
`--grep 'proxy access'` to check for the management startup message.

Proxy decisions use INFO-level tracing. Log filters, rate limits, rotation,
disk limits and volatile storage can all shorten coverage. A service restart
leaves retained entries in place. A host reboot clears volatile journals. Check
[journald.conf](https://www.freedesktop.org/software/systemd/man/latest/journald.conf.html)
for storage, retention and rate limits. Other process messages may contain
additional diagnostics. Review and redact exports before sharing them.
