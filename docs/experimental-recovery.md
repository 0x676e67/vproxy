# Experimental identity recovery

To run a replacement node,
[restore a backup under a new identity](backup-recovery.md#restore-as-a-new-node).
This build can capture and verify identity snapshots and maintain independent
witness records. It cannot activate a snapshot under the original identity.

## Identity and configuration snapshots

An identity snapshot includes selected private keys, startup configuration
and a quarantined database. Keep the package private. Start with a checked
launch plan that includes node mTLS. Choose `--surface api-only` or
`--surface web` to match the intended installation.

```sh
vproxy manage snapshot configure --plan /secure/edge-01-launch \
  --surface api-only --output /secure/edge-01-snapshot-config
```

Review `configuration.json` and add any settings you passed to `manage serve`
outside the plan. The management, node and optional ACME HTTP listeners need
separate local addresses. For example, `0.0.0.0:8443` overlaps `127.0.0.1:8443`.

Stop management on the source node. Replace `REPORTED_DATA_DIR` with the
`data_dir` printed by `snapshot configure`. For `setup prepare` this is the
`state/` directory inside the preparation directory. For `setup recover` it is
the original `restore --data-dir` directory. Choose a new output directory
outside that directory.

```sh
vproxy manage snapshot create --data-dir REPORTED_DATA_DIR \
  --config /secure/edge-01-snapshot-config/configuration.json \
  --output /secure/backups/edge-01-identity
vproxy manage snapshot verify --input /secure/backups/edge-01-identity
```

Run `snapshot verify` on the same operating system as the source. It checks
package integrity and the archived identities. It cannot establish freshness
or authorize a takeover. Keep the package intact. Never use the snapshot
directory or its `database/` subdirectory as a live `--data-dir`. The database
remains quarantined after verification. `recovery finalize` only accepts a
pending new-node restore.

## Witness records

An independent witness keeps the latest sequence and state commitment for a
registered writer. It holds no recoverable copy of that writer's data.
Use `vproxy manage witness --help` on the witness node to review `bind`,
`inspect` and `retire`. Stop that node's management service before binding
or retiring a writer. Retirement is permanent.

With the source service stopped, use `vproxy manage witness remote --help`
to inspect, reserve or confirm a transition over node mTLS. A reservation
does not commit anything on the source. Confirm only after establishing
that the source commit succeeded. If a reply is lost, keep the original
enrollment and transition files and inspect that exact binding before any
further action. Ordinary management writes do not advance a witness.
