# Proxy activity, runtime logs and audit logs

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

Filter by `outcome=tls_failed` to investigate HTTPS proxy handshakes.
The `tls_failure` field records the most specific category available.

| Category | Evidence at the proxy |
| --- | --- |
| `protocol` | A TLS message or negotiation error, such as an incompatible version. |
| `certificate` | A certificate error or certificate-related alert from the peer. |
| `early_close` | The connection closed or reset during the handshake. |
| `timeout` | The handshake or underlying I/O timed out. Logging adds no deadline. |
| `peer_handshake_failure` | The peer sent a generic [handshake failure alert](https://www.rfc-editor.org/rfc/rfc8446.html#section-6.2). The alert does not specify why. |
| `peer_alert` | The peer sent another TLS alert outside the categories above. |
| `tls_error` | The TLS library reported another error. |
| `io_error` | The proxy received another I/O error without a typed TLS cause. |

Other outcomes and older records without a category return `null`. Access
records omit raw errors, server names, certificates and handshake data.
A sequence of requests from one IP cannot recover a missing cause or
establish intent.

## Summarize proxy activity by source

Choose a time range and select **Summarize by IP**. Leave **Source IP**
empty to include all peers. If you select **Invalid credentials**, each
listed IP had at least one rejection. Its totals still include all other
decisions in that interval. Select an IP to inspect up to 128 decisions
with the same time range and no outcome filter. Choose **Back to IP summary**
to compare another source.

Quick filters narrow the loaded IPs without another journal query. Choose
**TLS failures ≥ 2** or **Invalid credentials ≥ 2** to find repeated failures.
An authentication challenge without credentials does not count as a rejection.
**TLS failure + auth challenge** requires both outcomes from the same IP in
the interval. **No verification recorded** means the scan found zero verified
decisions for that IP. An incomplete scan can miss verified activity.

Choose **All** to clear the quick filter and keep the original search.
Each selected IP keeps all its counts. The JSON export includes matching
IPs across all pages and records the selection in `quick_filter` separately
from the journal `query`.

The summary lists every matching IP in the scan, sorted by descending
`count`, then IP address. Counts and journal receipt times in Unix
milliseconds are decimal strings in the API and JSON export.

- `first_at_unix_ms` and `last_at_unix_ms` mark the earliest and latest
  decisions observed for that IP. Each decision counts once, including a
  handshake failure before authentication.
- `verified_count` includes every decision with a verified managed identity,
  even if the upstream connection failed. With no such decision the count
  is `"0"` and `last_verified_at_unix_ms` is `null`. User and credential
  IDs appear only in the details.
- `outcomes` lists nonzero counts. `tls_failures` breaks down the
  `tls_failed` count by reason, with `null` for unknown reasons. These
  failures already count toward the total.

### Look up one source network

In the IP summary, choose **Network info**. Check the address and recipient
before selecting **Query RIPEstat**. The management server sends that one
public IP over HTTPS to [RIPEstat](https://stat.ripe.net/docs/data-api/api-endpoints/prefix-overview.html).
Opening logs or details, filtering, refreshing and exporting never trigger a
lookup. Vproxy keeps lookup results out of logs, storage and JSON exports.

The result shows the latest visible routing prefix, all reported origin ASNs
and their holders where known. Routing can change after an event. The
holder's name alone cannot tell you who sent a request or why. For a possible
network measurement, you can also compare the IP with
[Censys's published ranges](https://docs.censys.com/docs/opt-out-of-data-collection).

The local administrator API uses `POST /api/v1/logs/access/network` with
the session cookie, matching `Origin`, `X-CSRF-Token` and a JSON body such as
`{"source_ip":"193.0.6.139"}`. Send no query parameters.

- HTTP 200 returns `prefix` and an `asns` array. Each item contains an
  integer `asn` and a nullable `holder`. No visible announcement gives
  `{"prefix":null,"asns":[]}`.
- HTTP 400 `non_public_source` blocks local and special-purpose addresses
  before contacting RIPEstat.
- HTTP 503 `source_network_unavailable` means the lookup failed. Each request
  allows five seconds and a 16 KiB provider response. You can still inspect
  and export logs.

## Check runtime events and storage

In **Runtime logs**, select a **Level** and a UTC time range, then choose
**Search**. A warning search finds warnings only. Check **Error** separately.
The list shows recognized service events such as a listener starting, a
delayed traffic checkpoint or a notification failure. Each row gives the
time, level, component and a fixed summary. The page omits raw messages,
dynamic fields, proxy decisions and unrecognized diagnostics.

Choose **Log storage** to check the oldest and newest journal records visible
for this service. These times cover the service across runs, regardless of
the current filters. There can be gaps between them. Disk usage covers the
active and archived files in a [dedicated journal](#give-a-system-service-a-dedicated-journal).
Vproxy leaves usage unknown on a shared journal or when it cannot verify the
directory. The host controls retention. The SQLite audit has separate limits.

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

## Export search results

Apply the filters in the desired tab, choose **Export JSON** and check the
record count before confirming. The browser saves the loaded results across
all table pages, including any audit source filter. It does not fetch more
history. The file includes the log type, export time, applied query, rows and
`truncated` flag. If results are incomplete, narrow the search before
exporting. Keep downloads private and review IP addresses, identifiers and
operational details before sharing.

## Query from the management API

Use a local administrator session on the management HTTPS listener. All
reads use `Cache-Control: no-store`. Missing or expired sessions and automation
credentials receive HTTP 403. No route accepts a remote node selector.
Searches return `{items, truncated}`. Export the types with
`vproxy manage api-spec`.

| Request | Result |
| --- | --- |
| `GET /api/v1/logs/access` | Search retained decisions for this service and node. |
| `GET /api/v1/logs/access?source_ip=192.0.2.5&outcome=invalid_credentials&since_unix_ms=1767225600000&until_unix_ms=1767226500000` | Rejected credentials from this peer during the first 15 minutes of January 1, 2026 UTC. |
| `GET /api/v1/logs/access/summary?has_outcome=invalid_credentials&since_unix_ms=1767225600000&until_unix_ms=1767226500000` | All decisions grouped by IP for peers with at least one rejection in the same interval. |
| `GET /api/v1/logs/runtime?level=warn&since_unix_ms=1767225600000&until_unix_ms=1767226500000` | Service warnings in the same interval. Each row includes `observed_at_unix_ms`, `level`, `component` and `message`. |
| `GET /api/v1/logs/storage` | No parameters. Returns `used_bytes`, `oldest_at_unix_ms` and `newest_at_unix_ms` as decimal strings or `null` when unknown. |
| `GET /api/v1/logs/audit` | Up to 128 matching records. `truncated` means more matches remain in the retained tables. |
| `GET /api/v1/logs/audit?resource_id=AAAAAAAAAAAAAAAAAAAAAA` | Replace the example with a complete resource ID, such as the activity row's `credential_id`. |
| `GET /api/v1/logs/audit?policy_revision=42` | Look up one retained policy change by its original revision. |

All journal filters are optional and must match together. Both proxy
searches accept one IPv4 or IPv6 address in `source_ip`. Use `outcome` to
filter individual decisions and `has_outcome` to select IPs in a summary.
Each takes one `AccessOutcome` value. For runtime events, `level` accepts
`info`, `warn` or `error`. The journal receipt time determines
`observed_at_unix_ms`, a decimal string. Use decimal Unix milliseconds, including
`since_unix_ms` and excluding `until_unix_ms`. Omit either bound to leave
that side open. Empty, inverted or out-of-range intervals return HTTP 400.

Each journal search scans up to 32,768 service entries or five seconds,
newest first. An unfinished scan sets `truncated` to true. A damaged,
node-tagged proxy event also marks the activity search as incomplete.
Source summaries have no separate row limit. An incomplete summary can
omit peers and undercount decisions. Its times cover only observed events.
Narrow the time interval to check for missing activity.

Decision details and runtime events apply filters before the 128-row limit
and also set `truncated` to true when another match exists.
For example, to look further back from a row at `1767225600123`, use
`until_unix_ms=1767225600124` to include that millisecond. For more than
128 matches in a single millisecond, filter by peer, outcome or level, or
inspect the journal directly. An empty result covers only readable, retained
entries within the search.

Both audit filters are exact. Combining them requires both to match. Invalid,
duplicate or unknown parameters return HTTP 400. Audit records
sort by decreasing time, then by table and descending table sequence. Undated
records come last. Compare `sequence` only within its original table. Audit
times are Unix milliseconds encoded as decimal strings or `null` when
unavailable. Revisions and sequences are decimal strings too.

## Check the system journal

Run management as a system or user service with standard error sent to the
local journal. The service account must be able to read its own records.
Vproxy uses the current process and invocation to verify access, then limits
history to the same machine, UID, system unit and, for user services, user
unit. It checks the [trusted journal fields](https://www.freedesktop.org/software/systemd/man/latest/systemd.journal-fields.html)
and, for proxy decisions, the node ID. Clients cannot supply units, file paths
or expressions.

Without a readable journal record from the current service, the APIs for
proxy details, source summaries, runtime logs and storage return HTTP 503
`access_log_unavailable`. This also applies outside Linux and when running
directly in a terminal. The SQLite audit log and normal process logging
remain available. Vproxy never changes
[journal permissions](https://www.freedesktop.org/software/systemd/man/latest/journalctl.html).
Membership in `systemd-journal` can expose logs from other services.

Check as the service account. For a [generated user service](operations.md#run-management-as-a-linux-user-service),
replace the example unit with the name from `unit_file`.

```sh
journalctl --user -u vproxy-management-NODE_ID.service --since '15 minutes ago' \
  --no-pager --grep 'proxy access'
```

For a system service, omit `--user` and use the installed unit name. For a
dedicated journal, also pass `--namespace=vproxy-management`. Remove
`--grep 'proxy access'` to check for the management startup message.

Proxy decisions use INFO-level tracing. Log filters, rate limits, rotation,
disk limits and volatile storage can all shorten coverage. A service restart
leaves retained entries in place. A host reboot clears volatile journals. Check
[journald.conf](https://www.freedesktop.org/software/systemd/man/latest/journald.conf.html)
for storage, retention and rate limits. Other process messages may contain
additional diagnostics. Review and redact exports before sharing them.

## Give a system service a dedicated journal

These host administrator steps apply to an existing **system** service on
Linux with [`LogNamespace=` support](https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html#LogNamespace=)
(systemd 246 or later). Keep generated user services under the user manager.
The example assumes a system unit named `vproxy-management.service` running
as a dedicated unprivileged account named `vproxy`. Substitute your unit and
account. Reserve the namespace `vproxy-management` for this service alone.
Use a separate namespace for each instance.

### Set a retention policy

Create a drop-in for this namespace. The example requests 256 MiB of
persistent journal space, 14 days of retention, daily rotation and compression.

```sh
sudo install -d /etc/systemd/journald@vproxy-management.conf.d
sudoedit /etc/systemd/journald@vproxy-management.conf.d/70-retention.conf
```

Save the following settings in the file.

```ini
[Journal]
Storage=persistent
SystemMaxUse=256M
MaxRetentionSec=14day
MaxFileSec=1day
Compress=yes
```

The [journal limits](https://www.freedesktop.org/software/systemd/man/latest/journald.conf.html#SystemMaxUse=)
apply to the namespace. Space pressure can shorten retention. Journald rotates
files as they age or fill and removes archived files. Active files can keep
usage above the target. Check the merged configuration and start or restart
only the dedicated journal.

```sh
sudo systemd-analyze cat-config systemd/journald@vproxy-management.conf
sudo systemctl restart systemd-journald@vproxy-management.service
```

### Grant read access and route the service

On a host with filesystem ACL support, let the service account list and
traverse the dedicated journal directory and read existing and newly rotated
files. Repeat this step if the directory is recreated.

```sh
sudo systemd-tmpfiles --create - <<'EOF'
a+ /var/log/journal/%m.vproxy-management - - - - u:vproxy:r-x,d:u:vproxy:r-x
a+ /var/log/journal/%m.vproxy-management/*.journal* - - - - u:vproxy:r--
EOF
```

Run `sudo systemctl edit vproxy-management.service` and add this drop-in.
The namespace routes writes. The read-only bind makes the same files visible
at the local journal path inside the service. The host's default journal
stays in place.

```ini
[Service]
StandardError=journal
LogNamespace=vproxy-management
BindReadOnlyPaths=/var/log/journal/%m.vproxy-management:/var/log/journal/%m
```

Restart the management service during a maintenance window. Sign in again
and check **Runtime logs** and **Log storage**. Earlier entries stay in their
original journal.

```sh
sudo systemctl restart vproxy-management.service
sudo journalctl --namespace=vproxy-management --disk-usage
sudo journalctl --namespace=vproxy-management -u vproxy-management.service \
  --since '15 minutes ago' --no-pager
```

### Reclaim space in the dedicated journal

For routine cleanup, let journald apply the policy above. To enforce the age
and size targets immediately, first confirm that only this service uses the
namespace and preserve any records you need. The following commands rotate
the dedicated journal and permanently delete eligible archived files in
that directory. A unit or time filter on a log listing cannot restrict a
[vacuum operation](https://www.freedesktop.org/software/systemd/man/latest/journalctl.html#--vacuum-size=).

```sh
sudo journalctl --namespace=vproxy-management --rotate
sudo journalctl --directory="/var/log/journal/$(cat /etc/machine-id).vproxy-management" \
  --vacuum-time=14d --vacuum-size=256M
sudo journalctl --namespace=vproxy-management --disk-usage
```
