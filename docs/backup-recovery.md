# Backup and recovery

## Management data format

This build runs management on schema 32. Startup, status and backup verification
never migrate a database. To keep a schema 31 node, stop management and use the
new binary as the account that owns the data. Finish any pending recovery review
with the previous binary first. Keep a private, stopped copy of the whole data
directory, separate keys and configuration if you need to roll back in place.

Choose a **new** backup directory outside the data directory under an existing
private parent. Replace the sample paths with your own.

```sh
vproxy manage upgrade --data-dir /var/lib/vproxy/management \
  --backup /secure/backups/edge-01-schema31
vproxy manage verify-backup --input /secure/backups/edge-01-schema31
vproxy manage status --data-dir /var/lib/vproxy/management
```

The upgrade takes the offline locks, writes and verifies a schema 31 database
package, then commits the schema change. Check that the backup reports
`schema_version=31`, status reports `schema_version=32`, and both show the same
`node_id`. Restart with the original configuration and keys. The upgrade adds
[audit data](logs.md) and leaves older untimed records undated.

An existing backup path or failed backup check stops the upgrade before any
schema change. After an interruption, check status and the backup before
retrying. Keep incomplete output separate. The previous binary cannot run a
schema 32 database. A database package alone cannot restore a running node
with its original identity.

Verification accepts schema 31 and 32 packages. Restoring as a new node creates
schema 32. For earlier schemas, keep the old state intact and
[prepare a separate installation](getting-started.md#2-prepare-the-node).

## Back up management state

Stop management on the node. Set `--data-dir` to its state directory and choose
a new backup directory under an existing private parent.

```sh
vproxy manage backup --data-dir /var/lib/vproxy/management \
  --output /secure/backups/edge-01-backup
vproxy manage verify-backup --input /secure/backups/edge-01-backup
```

Keep `vproxy-backup.json` and `vproxy-backup.sqlite3` together in their
private directory. The database contains sensitive user and authorization
data. A completed package uses backup format 3. The database inside has a
different SQLite application ID from a running node, so copying or renaming
the file cannot turn it into a live data directory.

`verify-backup` checks the database package. It reports `image=database` for
an ordinary backup and `image=identity` for the `database/` subdirectory of an
[identity snapshot](experimental-recovery.md). To check the archived keys and
startup configuration as well, run `snapshot verify` on the whole snapshot.
Ordinary database backups omit those files.

## Restore as a new node

Choose a destination that does not exist, even as an empty directory. Keep it
separate from the verified backup. Use the DNS name or unbracketed IP address
that the new node will use for mutual TLS.

```sh
vproxy manage restore --as-new-node \
  --input /secure/backups/edge-01-backup \
  --data-dir /var/lib/vproxy/edge-01-recovered \
  --node-name edge-01-new.example.com
vproxy manage recovery status --data-dir /var/lib/vproxy/edge-01-recovered
```

The terminal asks for the new display name, administrator and password.
For unattended setup, pass both `--name` and `--administrator` with
`--password-stdin` and redirect one password line from a protected file.

The new node has its own ID, key and certificate request. Imported users start
disabled with no protocol or routing permissions. Addresses and pools start in
the draining state. The import excludes credentials, peer trust, automation
grants and history. Traffic starts a new meter epoch with a history gap.

Check the source node ID and imported counts in `recovery status`. When the
phase is `pending_review`, finalize using the exact `recovery_id` it reports.

```sh
vproxy manage recovery finalize --data-dir /var/lib/vproxy/edge-01-recovered \
  --expected-id=RECOVERY_ID
```

If restore or finalization stops unexpectedly, keep the destination and check
`recovery status` before doing anything else. Finalization runs once and starts
no listeners. When the phase is `ready`, prepare TLS with the same recovery ID
and the hostname from `--node-name`. Choose a separate, new setup directory.

```sh
vproxy manage setup recover --data-dir /var/lib/vproxy/edge-01-recovered \
  --expected-id=RECOVERY_ID --output /secure/edge-01-prepared \
  --authority-public /secure/authority-public.json \
  --authority-sha256 REPLACE_WITH_REPORTED_SHA256 \
  --admin-origin https://admin.example.com:8443 \
  --node-origin https://edge-01-new.example.com:8444
```

Keep the recovered directory and its `node.key` in place. Follow the
[signing and launch steps](getting-started.md#3-sign-the-request) using the new
prepared directory. Register the new identity with peers, review permissions
and issue new proxy credentials before enabling users.

## Recover an administrator password

If you know the current password, change it in your browser account settings.
The change signs that administrator out of all active sessions.

If you lose the password, stop management and prepare a private password file.
Choose a new path for the required SQLite backup.

```sh
vproxy manage reset-password --data-dir /var/lib/vproxy/management \
  --administrator admin --password-stdin \
  --backup /secure/backups/before-password-recovery.sqlite3 \
  < /secure/new-admin-password
```

The password reset saves a single SQLite file. Keep it private and separate
from the packaged backups used by `verify-backup` and `restore`. Restart
through the installation's normal launch plan.
The command resets an existing administrator's password. Proxy passwords stay
unchanged. If the response is lost, check whether the new login works before
attempting another reset.
