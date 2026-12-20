# Operate a node

## Run management as a Linux user service

Start with a checked [launch plan](getting-started.md). Generate a unit without
installing or starting it:

```sh
vproxy manage setup service --plan /secure/edge-01-launch \
  --output /secure/edge-01-service
vproxy manage setup check --input /secure/edge-01-service
```

The output reports `unit_file`, named `vproxy-management-NODE_ID.service`.
Install it through the user service manager under the same account that owns the
state and keys. Keep the executable, launch plan and generated service directory
at their original paths. Before each start, `ExecStartPre` checks the original unit
file and the `public.json` and `complete.json` files in that directory.
Use the reported unit name for `systemctl --user status`, `stop` or `restart`.

The separate `vproxy systemd` CLI manages a standalone proxy service. It is not a
replacement for the generated management unit.

## Pause new proxy operations

Use the node card's maintenance controls to pause admission. For a
[remote change](nodes.md#apply-a-remote-change) the target must be online.
Check that the saved policy has also been applied. Existing authorized work
continues and the management API stays available.

Read `GET /api/v1/proxy/runtime` locally or
`GET /api/v1/targets/{id}/proxy/runtime` for a target. When `running` is true
and `runtime.active_operations` is present, the live policy matches
`saved_revision` and `saved_accepting`. The durable publication record alone
cannot establish that. Check `can_resume` before resuming. A management-only
node can save admission for the next startup. A stopped managed service must
start its listeners first.

Resuming admission is a separate confirmed action. A new owner or policy revision
can invalidate the original maintenance decision, so read the latest state first.

## Drain listeners

After confirming the pause is applied, request a listener drain in the node
card. A `202` response means the node accepted the request. On both local and
registered nodes, use `GET` on the returned `Location` to check that exact
request. The drain closes listeners and waits for existing operations to finish. Long-lived CONNECT,
SOCKS5 BIND/UDP, keepalive or QUIC sessions can keep it waiting indefinitely.

A successful `drained` result means the local protocol drivers finished. An
interrupted or failed result is not success, even with zero remaining operations.
Management stays available while draining. To accept traffic again, restart
the proxy listeners explicitly, check readiness and then resume admission.

If the browser closes or the response is lost, retain the original runtime and
request IDs. Use `GET /api/v1/proxy/runtime/drains/{runtime_id}/{request_id}`
or the corresponding target path to check the original request. A replacement
process cannot establish what happened to the original request. Use GET for
progress checks. Use a new request ID only for a separate operation.

In **Nodes**, use **Find node** in the pending drain reminder to show the
target even if it was retired or filtered out. If necessary, reactivate its
registration and bring the target online before looking up the original
request. The browser keeps separate reminders for each administrator,
controller and remote target. Until you review the result, other targets
and registration controls remain available.

## Update or uninstall a binary

```sh
vproxy self update
vproxy self notices
```

The updater keeps the current build mode and requires the archive and matching
checksum for the compiled target. Check the
[management data format](backup-recovery.md#management-data-format) before
replacing a binary. Keep incompatible data directories intact and
initialize a separate node. The updater leaves service restarts to you.

Stop services before `vproxy self uninstall`. Keep private state and backups until
you have decided how to retain or remove them. If an update reports an uncertain
replacement, inspect the executable and saved result before repeating it.

See [Monitoring](observability.md) for alerts and a redacted diagnostic command.
