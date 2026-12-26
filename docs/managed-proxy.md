# Users and proxy connections

Start with a running management node. Use a [Web build](getting-started.md) for
browser administration; an API-only node can be managed by a Web controller.

## Start a listener

Open **Proxy service** on a node that owns its policy locally. Choose the
protocols, listener addresses and limits, then select **Enable proxy**.
Use TCP ports distinct from the management, node mTLS and ACME challenge ports.
Wait for **Listening** before testing a connection. If you lose the response,
look up the original service operation before submitting another.

Set **Listen IP** to `127.0.0.1` or `::1` for local access only. Use `0.0.0.0`
for all IPv4 interfaces, `::` for all IPv6 interfaces, or a specific IP to
listen only on that address.

For remote clients, set **Client host** to a reachable hostname or IP address.
Avoid loopback and wildcard addresses here. Web-managed TLS listeners use
the [management certificate](certificates.md). Choose a client hostname it covers.

Leave **Client port** blank to follow **Listen port**. If a router forwards
port `8443` to the listener on `18443`, enter `8443` in **Client port**.

**Stop proxy** uses the latest saved configuration. Your unsaved edits stay
on the page as a draft.

An installation started with a fixed `--proxy-config` uses that file as its startup
configuration. Its service settings are read-only in the Web interface. Prepare
a new configuration and launch plan to change that kind of installation.

## Create a user and credential

1. Select the node that should own the user. Check the local/remote scope shown
   by the interface before making a change.
2. Create the user, set a concurrency limit and enable the required protocols.
   The HTTP permission includes HTTPS. [Traffic](observability.md#traffic)
   counts them separately.
3. After saving, check the node and user ID. Select **Create proxy credential**
   to issue the first login and password, or **Not now** to finish without one.
4. After issuance or rotation, check the node, endpoint and full login in the
   connection preview. On a phone, **Settings** takes you to the endpoint
   selector. Switching a published endpoint in a ready preview rechecks the
   new destination automatically. For a manual address or other edits, select
   **Read authorization and generate**.
5. For HTTP, HTTPS or SOCKS5, **Copy proxy URL** and **Download** include the
   login and plaintext password. Keep each copy private. If the client uses
   separate fields, copy the endpoint, full login and password individually.
   The full login includes any selected route and TCP preset extensions.

To manage an existing user, search by display name or full user ID and open
**Connections**. **Create credential** adds a separate login. On a credential
row, **Connection and password** reads that credential's saved password.
Choose **Rotate password** to replace it, or open **More** to disable, enable
or permanently revoke the credential. Check the login and ID before confirming.

Creating a user alone does not create a usable password. A credential must be
active, its user must allow the chosen protocol, and the selected listener must
be running.

## Test the connection

The connection preview includes ready-to-run HTTP/HTTPS CONNECT and SOCKS5
CONNECT examples. They verify TLS normally and use a fixed example destination.
Generating or copying code does not test the connection. Password-bearing code
and files must stay private; a curl command can expose the password in shell
history and to local processes.

To keep the password out of the command, let curl prompt for it.

```sh
curl --proxy http://127.0.0.1:8080 --proxy-user EXPORTED_USERNAME https://example.com
```

For an HTTPS proxy with a private certificate, supply its CA and use the
proxy port. The following example assumes a listener on port 18443.

```sh
curl --proxy https://proxy.example.com:18443 --proxy-cacert proxy-ca.pem \
  --proxy-user EXPORTED_USERNAME https://example.com
```

The SOCKS5 URL uses `socks5://`. The curl and Python examples use `socks5h://`
so the proxy resolves the destination hostname. For MASQUE, copy the HTTPS
URI template into an HTTP/3 CONNECT-UDP client and supply the login and
password separately.

For a local diagnostic, open **Test this connection on your computer** and
download the password-free JSON profile. Select **Refresh** if it has expired.
For an HTTPS proxy with a private CA, run the following and enter the proxy
password when prompted.

```sh
vproxy manage test-connection --profile vproxy-connection-profile.json --proxy-ca proxy-ca.pem
```

The diagnostic sends real, metered traffic to `https://example.com/`. It supports
HTTP, HTTPS and SOCKS5 CONNECT. For HTTP or SOCKS5, omit `--proxy-ca` and use
`--allow-plaintext` only if you accept sending the proxy password without TLS.

## Find the connection again

Open **Connections** on the same node and user. Check the login, then choose
**Connection and password**. The browser can remember the endpoint for this
credential. It does not store the password or routing selections.
**Refresh** checks the current settings. **Reload password** also reads the
saved password and updates the preview when the settings are complete.

The node needs both the encrypted password in its database and the key in
`secrets/proxy-secrets.key` under its state directory. A database backup alone
cannot recover passwords. If the key is unavailable or the integrity check
fails, check the node's private files. Reading a password never rotates it.

Disabling a credential prevents new logins and preserves its saved password.
Rotation keeps the login name and replaces the password for new authentication.
Revocation permanently disables a credential and prevents password retrieval.
These changes leave existing operations running.

## Understand change results

The Web interface submits user and credential edits directly to the selected
node. **Saved** means the node stored the policy. **Applied** means its live
proxy accepted that policy. Test the connection separately.

If the result is **unknown**, refresh the user or credential list on that same
node. Check the current credential and its saved password before creating or
rotating another one. These direct edits have no operation ID to look up.
**Local history** shows your own [user API operations](automation.md#automate-user-changes)
on the local node, including reservations and recorded results. Each automation
identity can read only its own records.

## Routing and device presets

In **IP resources**, filter the current **Addresses** page by name or IP.
Use **Find an address by ID** to look up a full address ID across pages.
Under **Shared pools**, open **Members** for the pool. Choose an address
of the same family by name or IP, or use **Enter ID** for an address on
another page. Select **Add address** to confirm. Pool membership does
not grant users access or verify connectivity.

**Allow legacy/default routing** (`legacy_allowed`) lets a user use the node's
default route and configured CIDR extensions. To restrict a user to specific
addresses or pools, disable this option and grant those resources explicitly.
Disabling it with no grants denies all new routes for that user.

Built-in TCP presets select a device profile. They grant no additional address
permissions. The registered server IP is a display label and can differ from
the actual egress address.

### Read individual settings

Use GET under `/api/v1/proxy` for the local node or
`/api/v1/targets/{id}/proxy` for a registered node. Each of these reads
returns the policy `revision` as a decimal string and the selected `item`.

| Path | Contents of `item` |
| --- | --- |
| `/addresses/{resource}` | Address details |
| `/users/{resource}/routing` | User routing permission |
| `/users/{resource}/presets` | User preset settings |
| `/pools/{resource}/presets` | Pool preset settings |

For the preset catalog, read `GET /api/v1/proxy/presets` or the corresponding
registered target path. Only `backend.state` equal to `ready` includes
`backend.abi_version`, `backend.available_presets` and `backend.operations`.
Other states describe why the engine is unavailable. Policy grants can still
be saved. Include `default_preset` in user and pool settings, using `null` to
clear the default. An empty `allowed_presets` grants no presets.

See [Node management](nodes.md) for remote scope and [Monitoring](observability.md)
for health and traffic observations.
