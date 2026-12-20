# Certificates

Clients check the certificate for each connection they make.

| Connection | What needs to trust it |
| --- | --- |
| Browser management HTTPS | The administrator's browser or API client |
| Node-to-node mutual TLS | Both nodes, plus each node's peer registry |
| HTTPS or MASQUE proxy | The proxy client |

Node mTLS has its own keys and trust roots. HTTPS and MASQUE listeners configured
in **Proxy service** share the management certificate. Clients must use a name
on that certificate and trust its issuer. Listeners configured through
`--proxy-config` use the certificate files specified in that configuration.

## Manual certificate setup

[The setup guide](getting-started.md) creates private keys on each node and sends
only public requests to a signing machine. The offline signer issues certificates
that expire 90 days after signing. To allow for clock differences, the start time
can be up to five minutes before signing, but never before the issuer becomes
valid. Keep the signing authority private and plan renewal before expiry.

A browser using a private management certificate needs the public management CA
installed through your normal trust process. Proxy clients use their own proxy-CA
settings. Node mTLS additionally requires the exact peer certificate to be registered.

## Renew a manually managed node

On the signing machine, sign the original public request into a new directory.
Keep the original node keys in place.

```sh
vproxy manage setup sign --authority /secure/vproxy-authority \
  --request /secure/edge-01-request.json --output /secure/edge-01-signed-renewed
```

Return the signed directory to the original node. Recreate the plan with the
same listener addresses and options. This example uses the loopback defaults.

```sh
vproxy manage setup plan --prepared /secure/edge-01 \
  --response /secure/edge-01-signed-renewed --output /secure/edge-01-launch-renewed
vproxy manage setup check --input /secure/edge-01-launch-renewed
```

[Register the replacement](nodes.md#register-a-peer) `node.pem` on each peer
using its current authorization revision. Switch to the new plan and probe
both directions of mTLS before revoking the old public certificate. If you
use a [Linux user service](operations.md#run-management-as-a-linux-user-service),
generate a new unit for this plan.

## Automatic browser HTTPS

ACME obtains and renews the management certificate for one public DNS name.
Web-managed TLS proxies follow that renewal. Renew node mTLS separately.
The default Let's Encrypt staging environment issues test certificates.
Choose `--acme-production` for a publicly trusted certificate and use
`--acme-accept-terms` only after accepting the selected CA's terms.

The following example starts an initialized node with ACME and no node mTLS
listener. The DNS name must point to this host. For the default `tls-alpn-01`
challenge, public TCP port 443 must reach the HTTPS listener.

```sh
vproxy manage serve --data-dir /var/lib/vproxy/management \
  --bind 0.0.0.0:443 --public-origin https://admin.example.com \
  --acme --acme-accept-terms --acme-production \
  --acme-contact operator@example.com
```

For a prepared node, pass the same ACME flags to `manage setup plan`. Use
the DNS name from `--admin-origin`, set `--admin-bind` for the HTTPS listener,
and provide the signed response for node mTLS. Creating or checking a plan
does not contact the CA. The server requests the certificate after startup.

For `--acme-challenge http-01`, also set `--acme-http-bind` to a separate
listener reachable on public TCP port 80. Omit that bind for `tls-alpn-01`.
You must arrange DNS and firewall access yourself.

An administrator can read `GET /api/v1/tls/acme` without starting an issuance
attempt. In ACME mode, only `activity: "waiting"` includes
`next_attempt_at_unix_s`, a decimal string in Unix seconds. A renewal can be
in progress while the current certificate remains valid.

## Inspect an interrupted ACME order

Stop management and inspect the saved order offline. Use the original data
directory, public origin and environment (`staging` or `production`).

```sh
vproxy manage acme inspect --data-dir /var/lib/vproxy/management \
  --public-origin https://admin.example.com --environment production
```

Only `recoverable_ordered` identifies a unique local result that can be restored.
If you can confirm the account key has stayed unchanged, use
`vproxy manage acme recover-order` with the same arguments,
`--expected-sha256` set to the reported `confirmation_sha256` and
`--account-unchanged`. This restores the local order record. It does not confirm
issuance. If the outcome is still unknown, keep the cache and inspect it again
before placing any new order.
