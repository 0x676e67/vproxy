# Monitor and troubleshoot

## Read the node card

Check the node identity and selected local/remote scope first. Then distinguish:

- Listener readiness: whether the expected proxy or HTTPS listener is running.
- Address health: whether an observed bind or TCP check succeeded recently.
- Egress: an actual observation of the address used to reach a destination.

A registered server IP is a label, not an egress measurement. Missing or expired
observations should remain unknown; zero traffic and unavailable traffic are
different states.

Read address observations with `GET /api/v1/proxy/health` or
`GET /api/v1/targets/{id}/proxy/health`. Pages contain up to 16 entries in
address ID order. Pass a non-null `next_cursor` as `after` to read the next page.

## Traffic

vproxy counts accepted proxy payload separately for HTTP, HTTPS, SOCKS5 and
MASQUE. Totals exclude wire overhead and cannot prove remote delivery.
The client-to-proxy connection determines the protocol. For example,
a CONNECT tunnel to an HTTPS destination through an HTTP proxy counts as HTTP.
The same HTTP access permission covers both HTTP and HTTPS proxies.

Use a browser administrator session to read totals and history. The same
`protocol` filter accepts `http`, `https`, `socks5` or `masque` on all four routes.

| Data | Local node | Registered target |
| --- | --- | --- |
| Totals | `GET /api/v1/proxy/traffic` | `GET /api/v1/targets/{id}/proxy/traffic` |
| History | `GET /api/v1/proxy/traffic/buckets` | `GET /api/v1/targets/{id}/proxy/traffic/buckets` |

The default scope is the whole node. Add `scope=user` or `scope=pool` with
the corresponding `id` for a narrower view. Totals also accept `scope=credential`
with a credential ID. In a response, the whole-node scope is
`{"kind":"node"}`. Each narrower scope includes its `id`. Update the
controller and target together, as node traffic reports use the same format.
For hourly HTTPS history, use
`GET /api/v1/proxy/traffic/buckets?protocol=https&resolution=hour`.
History retains up to 60 one-minute windows, 48 hourly windows and 30 daily
windows, aligned to UTC.

For each scope and resolution, `retention_floor` gives the earliest recorded
window still available, in Unix milliseconds. It stays the same across pages
of the same snapshot, even on an empty last page or when `protocol` matches
no rows. If no windows remain, local and cached history report the node's
expiry cutoff when available. Otherwise the floor is null. `retention_gap`
is true when `after` precedes that floor. Normal expiry moves the cutoff
without setting `history_gap`.

Open **Traffic** to check the selected node's `meter_epoch` and any limits
on comparisons within that epoch.

- `loss_possible` means totals may omit traffic, for example after a run
  ended without confirming its final checkpoint.
- `history_gap` means some detail may be missing. A full history store or
  a clock jump can leave gaps even when totals were saved. Earlier versions
  also set this flag on normal expiry. Existing flags keep their original value.
- `time_uncertain` means the clock was unavailable or changed unexpectedly.
  Traffic during that interval may have no UTC window.

The node logs an unclosed run when the next proxy run starts. Use the
previous run ID and last checkpoint time to investigate. Clock and capacity
warnings include the meter epoch and cursor.

A missing row or unavailable reading differs from an explicit zero.
Local live totals can overlap the last saved checkpoint, so adding the
two can count bytes twice. Remote node totals and history come
from the controller's cache. Check the status and age of a reading. Pausing a
registration or revoking access can leave earlier readings visible. If the
controller detects a rollback or quarantines the meter, it reports that
condition first. Narrower target queries contact the target directly and
return saved counters.

## Alerts and history

The bell counts unread changes on this management node, one per alert episode.
Follow the resource link to investigate, or select the event number to see the
original change. **Latest state** shows the latest stored state of that episode
without running a new health check. Opening a link leaves the change unread.

Under **Alerts**, **Current** lists active alerts and **Ended** shows recent
recoveries and stops in monitoring. Both lists reset when management restarts.
**Events** retains changes and read receipts across restarts, up to the history
limit. A stop in monitoring says nothing about recovery.

Failed or overdue traffic checkpoints still raise alerts. A later successful
checkpoint can confirm recovery. Historical limits stay on **Traffic**.
Upgrading ends monitoring of old `traffic_continuity` episodes without
adding an event, declaring recovery or marking anything as read. Earlier
events and read receipts remain in **Events** under the usual retention limits.
You can still mark unread changes as read.

**Mark as read** records review for all administrators on this node. It leaves
the alert state unchanged. **Mark all as read** includes older pages up to the
event sequence captured when you opened or refreshed the inbox. Later changes
remain unread. If the response is lost, open **Review results** and read the
original episode. Finishing the review clears only the browser reminder. It
does not resend the request or mark a later change as read.

Remote collection can fail independently of the remote service. An unreachable
target has unknown health. With node mTLS configured, add `--observe-target-alerts`
to `manage serve` to collect active targets' own observations in the background.
The controller retains their source and records collection problems separately.
It skips historical traffic flags from older targets during background
collection. Reading an older target directly can still show its original
alerts. The controller does not import the target's event history.
Check [direct change results](nodes.md#apply-a-remote-change) on the affected
resource.

## Webhook notifications

Notifications are disabled until a local browser administrator configures a
receiver. Use an HTTPS endpoint you control. The receiver must be publicly
addressable under the delivery policy; loopback and private-address destinations
are rejected. Automation tokens and remote node ownership do not grant permission
to change this local outbound authority.

Check the saved configuration and delivery result. Explicit retry is a separate
action, and a lost configuration response should be reconciled using its original
operation ID. Finishing a browser review does not send another notification.

## Collect a diagnostic report

```sh
vproxy manage diagnose --data-dir /var/lib/vproxy/management
```

This inspects the selected existing state offline and prints a redacted report.
It does not start listeners, probe an address or scan arbitrary logs. Read its
coverage and error fields before interpreting a missing observation. Review the
report before sharing it; keep databases, keys and raw credential files private.

For command options, use `vproxy manage diagnose --help`. For a failed connection,
check [Users and proxy connections](managed-proxy.md) before rotating credentials
or recreating users.
