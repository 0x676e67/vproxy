# Manage multiple nodes

Each node has its own database, users, proxy credentials and identity. A Web
controller can show other nodes and manage the policy they explicitly delegate.
An API build is sufficient on a child node.

## Register a peer

Node-to-node traffic uses mutual TLS, separate from browser HTTPS and proxy
passwords. Obtain the peer's node ID, node certificate, CA and expected TLS name
through a trusted process.

Run this on the node accepting the peer. Keep the `=` between the option and
its value so that IDs starting with `-` are read as values.

```sh
vproxy manage peers register --data-dir /var/lib/vproxy/management \
  --node-id=PEER_NODE_ID --name edge-02 \
  --ca /secure/node-ca.pem --certificate /secure/edge-02-chain.pem \
  --server-name edge-02.example.com
vproxy manage peers list --data-dir /var/lib/vproxy/management
```

Register each node on the other, even when only one will issue changes.
For an existing peer, include `--expected-revision` with the current
`authorization_revision` from `peers list`. vproxy checks the CA chain,
the exact registered certificate and the current authorization for that peer.

With both node listeners running, use the read-only probe in each direction.

```sh
vproxy manage peers probe --data-dir /var/lib/vproxy/management \
  --endpoint https://edge-02.example.com:9443 --peer-id=PEER_NODE_ID \
  --ca /secure/node-ca.pem \
  --cert /secure/edge-01-chain.pem --key /secure/edge-01-key.pem
```

## Add a target to the controller

In **Node management**, choose **Connect a node**. If the child still needs
setup, open **Installation, certificates and control**. You can return to
the registration form without losing your draft.

1. Enter the enrolled node ID and the HTTPS origin of the node's mTLS
   listener. Use the name from its certificate. The optional server IP is
   a display label and does not change the control address, DNS or routing.
2. Leave **Enable remote management** checked to allow requests, then choose
   **Save registration**. This updates the local registry. The child must
   [grant control](#delegate-proxy-policy-control) separately.
3. Choose **Read and verify** to check the child's policy. When the node and
   controller IDs match, **Manage proxy users** opens that child's users.
   This read cannot establish ongoing availability or proxy connectivity.

To check again, find the node by name, origin, IP or ID and choose
**Check control**. **Proxy maintenance** reads the selected node's runtime
state. The **Proxy service** page manages only the local node.

Open **Details and configuration** to edit or pause remote management.
Disabling a target stops new calls from this controller. It cannot cancel a
request the target has already received or pause proxy traffic on that node.

To change only the registration state, send `POST /api/v1/targets/{id}/state`
with the current registration revision, for example
`{"expected_revision":"4","state":"paused"}`. Use `active` to resume calls.
Use `retired` to stop calls and hide the entry from the default list.
`GET /api/v1/targets?include_retired=true` also shows retired entries.
You can reactivate one with its current revision. These changes preserve the
peer certificate registration and the last known policy position.

`GET /api/v1/targets/{id}` returns `observed: null` until the controller has
seen a policy position. After that, `observed` contains `epoch` and
`policy_revision`. Use a fresh policy read to check availability.

## Delegate proxy-policy control

Registering a peer establishes identity. To delegate proxy policy with the CLI,
stop `manage serve` on the child. This also stops its managed proxy listeners.
Run the following on the child with the active controller's node ID and the
`epoch` reported by `owner status`.

```sh
vproxy manage owner status --data-dir /var/lib/vproxy/management
vproxy manage owner grant --data-dir /var/lib/vproxy/management \
  --controller-node-id=CONTROLLER_NODE_ID --expected-epoch CURRENT_EPOCH
```

Each grant advances the epoch, even when the owner stays the same. If you lose
the result, read `owner status` before another change. Restart the child after
confirming ownership.

To take control back later, stop the child service again and use the latest epoch.

```sh
vproxy manage owner takeover --data-dir /var/lib/vproxy/management \
  --expected-epoch CURRENT_EPOCH
```

## Apply a remote change

Use the same proxy API for the local node and each registered target. Run the
controller, target and Web interface from the same build. The controller sends
one mutual TLS request to `/node/v1/proxy/changes` for each remote edit. The
target must be online. An offline target receives no queued work on reconnect.

| Action | Local node | Registered target |
| --- | --- | --- |
| Read policy | GET /api/v1/proxy/policy | GET /api/v1/targets/{id}/proxy/policy |
| Submit an edit | POST /api/v1/proxy/changes | POST /api/v1/targets/{id}/proxy/changes |
| Check admission and listeners | GET /api/v1/proxy/runtime | GET /api/v1/targets/{id}/proxy/runtime |

For a POST, use your session, configured `Origin` and `X-CSRF-Token`. A local
request takes `expected_node_id` from `node_id`, `expected_epoch` from
`controller_epoch` and `expected_revision` from `saved_revision` in the
policy response. For example, this JSON pauses new operations at revision 17.

```json
{
  "expected_node_id": "AQEBAQEBAQEBAQEBAQEBAQ",
  "expected_epoch": "2",
  "expected_revision": "17",
  "change": { "kind": "admission", "data": { "accepting": false } }
}
```

For a remote edit, use the selected target's policy and match its node ID to
the URL. Put the same JSON under `request` and add the registration revision from
`GET /api/v1/targets/{id}`. The controller checks this outer revision before
sending the inner request. Password reads and listener drains use the same
envelope. A password read requires the user ID and current credential generation
on both routes.

```json
{
  "expected_target_revision": "4",
  "request": {
    "expected_node_id": "AQEBAQEBAQEBAQEBAQEBAQ",
    "expected_epoch": "2",
    "expected_revision": "17",
    "change": { "kind": "admission", "data": { "accepting": false } }
  }
}
```

A `200` reply includes `controller_epoch`, `revision`, `applied` and `result`.
A reply with `"revision": "18"` and `"applied": false` means the target saved
revision 18 without applying it to a running proxy. Advertised endpoint changes
use the revision and generation from
`GET /api/v1/targets/{id}/proxy/endpoint-settings` and return `"applied": null`.
See the [API reference](automation.md#export-the-api-reference) for other changes.

If the connection fails before the request is sent, the controller returns
`502 node_unavailable` or `504 node_timeout`. Check the connection and reload
the target. A `403` can mean that the node refused the controller. Check the
current owner and certificate registration.

On `409 target_changed`, reload both the registration and the target policy.
The controller can reject an old ownership epoch or policy revision even when
the registration is unchanged. For any conflict, refresh the affected resource
and review the new values before deciding which edits still apply.

If you get `502 node_change_unknown` or `503 request_timeout`, the target may have
saved the change. The same applies if you cancel the request or lose the reply.
Refresh the affected resource before deciding whether another edit is needed.
Direct changes have no ticket or result lookup.

## Check target identity and revisions

If you receive `502 node_protocol_unsupported`, check that both nodes support
the requested operation. A successful identity probe alone cannot establish this.

The controller tracks the ownership epoch and policy revision from policy
and runtime responses, including drains, and from successful policy edits.
Catalog reads, password reads and endpoint metadata use separate checks.

If either value in a reply is below the value known at the start of the
request, the controller sets `rollback_detected` and blocks access. A stale
request alone does not set this flag. Verify the target's identity and state.
To bring up a copy from a backup,
[restore as a new node](backup-recovery.md#restore-as-a-new-node).

See [Certificates](certificates.md) when replacing a node certificate, and
[Operating a node](operations.md) before stopping listeners.
