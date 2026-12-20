# Automation and API

Use an API or Web build. Browser administration uses a session cookie and CSRF
protection. Give scripts a separate scoped automation identity. Keep its Bearer
header separate from browser cookies, node mTLS and proxy credentials.

## Create a read identity

Choose a new file in an existing private directory on the node.

```sh
vproxy manage automation create --data-dir /var/lib/vproxy/management \
  --name monitoring --valid-for 86400 --output /secure/edge-01.header
vproxy manage automation list --data-dir /var/lib/vproxy/management
```

The default scope is `users:read`. Validity must be between 60 seconds and 90 days.
The private output contains a complete Authorization header. You cannot recover
it with `list`. Keep its contents out of command arguments, URLs, traces and logs.

Use the CLI to read one page of users.

```sh
vproxy manage query users --origin https://admin.example.com:8443 \
  --ca /secure/admin-ca.pem --header-file /secure/edge-01.header --limit 25
```

Curl can also read the header from its protected file.

```sh
curl --disable --noproxy '*' --proto '=https' --connect-timeout 10 --max-time 10 \
  --cacert /secure/admin-ca.pem --header @/secure/edge-01.header \
  'https://admin.example.com:8443/api/v1/proxy/users?limit=25'
```

The CLI validates the HTTPS origin, CA and response. Search continuations bind
the query and policy revision. Restart a search when that context changes.
Ordinary list pages can reflect different database snapshots.

## Rotate or revoke

Use the ID and current generation from `list`. Rotation invalidates the old
token, preserves its scope and requires a new output file.

```sh
vproxy manage automation rotate --data-dir /var/lib/vproxy/management \
  --id=PRINCIPAL_ID --expected-generation 1 --valid-for 86400 \
  --output /secure/edge-01-next.header
```

After a lost issuance or rotation response, retain the output and inspect the
identity before retrying. The file or database change may already exist.

To permanently revoke an identity, check its generation again. This example
assumes generation 2.

```sh
vproxy manage automation revoke --data-dir /var/lib/vproxy/management \
  --id=PRINCIPAL_ID --expected-generation 2
```

## Automate user changes

Create a separate identity with `--scope users:write`. It can read local users,
create or edit them, change their active state and delete them. It has no access
to credentials, routing changes or remote control.

Use the same `--origin`, `--ca` and `--header-file` for every step. The examples
assume the write identity's header is in `/secure/edge-01-writer.header`.

1. Read `vproxy manage query operations context`. Check the `node_id`. Proceed
   only if `local` is true. A delegated policy belongs to its controller.
2. Save the intended user change as JSON in a private file. For example,
   `{"action":"create_user","name":"demo","protocols":["http"],"concurrent_limit":5}`
   allows HTTP and HTTPS proxy access. A usable connection also needs a
   [separately issued credential](managed-proxy.md#create-a-user-and-credential).
3. Run `vproxy manage operations reserve` with `--node-id`, `--expected-revision`
   (the returned `policy_revision`), `--expected-epoch` (the returned
   `expected_epoch`) and `--change-file`. Save the returned `id`. Reserving an
   ID leaves the user unchanged.
4. Run `vproxy manage operations execute` with the original arguments and
   `--id=OPERATION_ID`. Keep the file and expected values unchanged.

For HTTP clients, both POST bodies require `expected_node_id`, `expected_epoch`,
`expected_revision` and a `change` object. Copy the first three values from
`node_id`, `expected_epoch` and `policy_revision` in the context. Use decimal
strings for the epoch and revision. A missing or malformed ID or revision
returns `400 invalid_json`. A different node ID returns `409 operation_conflict`.

If the execution response is lost, look up the original ID using the same
identity. This read never executes the operation.

```sh
vproxy manage query operations get --origin https://admin.example.com:8443 \
  --ca /secure/admin-ca.pem --header-file /secure/edge-01-writer.header \
  --node-id=NODE_ID --id=OPERATION_ID
```

Read `result.state` in the returned receipt. A `reserved` record has no execution
result yet. For `saved`, `result.saved_revision` identifies the committed revision.
Check the running policy separately. For `rejected`, inspect `result.rejection`
before making another change. Only the field for the recorded outcome is present.

If you lost the reservation response,
`vproxy manage query operations list` with `--node-id=NODE_ID` shows this
caller's retained records. Never infer the original ID from list order or
automatically resubmit a lost request. A missing record does not prove that
the operation had no effect.

For the HTTP list endpoint, pass the returned `next_cursor` unchanged as
`before` to read older operations. The default page size is 25. A malformed
cursor or a `limit` outside 1–50 returns `400 invalid_pagination`.

## Export the API reference

```sh
vproxy manage api-spec > management.openapi.json
vproxy manage api-spec --automation > automation.openapi.json
```

Exporting these OpenAPI 3.1 documents needs no database, credential or running
service. The first describes browser administration. The second covers scoped
local user reads and operations.

Fields of type `Id` use 22-character unpadded base64url strings. A name must
contain 1–128 UTF-8 bytes with no control characters or surrounding whitespace.
Keep revisions and counters as decimal strings without signs or leading zeros.
A `Revision` starts at `1`. A `Sequence` allows `0`, including the initial
webhook configuration and the watermark for an empty inbox. Both fit a
signed 64-bit database integer. A `Counter` can reach `18446744073709551615`.
A `PositiveCounter` uses the same upper bound and starts at `1`. For example,
a health page can have sequence `"0"` before any samples exist. An individual
probe has a positive sequence or `null` if there is no sample.

A terminal page returns `"next_cursor": null`. Query clients must distinguish
that value from a missing cursor field. When replacing service listeners,
supply `public_address` for each listener. Use `null` to advertise no address.

A malformed ID, name or revision in a JSON body returns `400 invalid_json`.
A well-formed ID can still refer to the wrong node, and a valid revision can
still be stale. Alert and webhook endpoints that accept no query return
`400 invalid_query` if a query string is supplied. A malformed alert event
or episode ID in the path returns `400 invalid_resource_id`.

An OpenAPI `operationId` names the handler, for example
`reserve_user_operation`. Regenerate clients when these names change.
To check a reserved user operation after a lost response, use
the ID returned by `reserve`. For [direct changes](nodes.md#apply-a-remote-change)
in the Web interface, reload the affected resource instead.
