# Development

## Build and test

Use Rust 1.97 or newer. Work from a checkout and use the existing lockfile:

```sh
cargo test --locked
cargo test --locked --no-default-features --features management
cargo test --locked --no-default-features --features web-ui
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo +nightly fmt --all --check
```

Web tests and builds need a current frontend bundle. See [Installation](installation.md)
for the build commands. Use native Windows tests for Windows-specific behavior.

## Frontend

Node.js 22.12 or newer is required only for development:

```sh
cd web
npm ci
npm run dev:demo
```

Demo mode shows sample nodes and resets local additions on reload. Other
management pages link back to the samples. The demo never opens a session or
calls a management API. Add new authenticated pages to the management list in
`web/config/routes.ts` so the demo build leaves them out.

`npm run dev` uses the same-origin HTTPS management API. The live UI checks
the session before mounting navigation. Use `SessionController.resource` for
protected requests and pass its cancellation signal to the client.

To check and build the live UI, run the following commands.

```sh
npm run typecheck
npm test
npm run build
npm run preview
```

Cargo never invokes npm implicitly. `build:demo` output cannot be embedded in a
management binary. The frontend supports English and Simplified Chinese.

### WebUI API contract

The HTTP server and `vproxy manage api-spec` use the same `OpenApiRouter`.
Give each Rust handler a unique name. It becomes the OpenAPI `operationId`.
Declare the path, method, status and response type with `#[utoipa::path]`,
then register the handler with `routes!`. The shared mount adds the
`_on_target` operations and wraps their commands in `Registered<T>`. HEAD
operations use the GET name with a `_head` suffix. The automation export
follows the same grants as the request guard.

Put path and query extractors before the final `body::Json<T>` argument.
The handler signature supplies the request schema and the extractor enforces
the body limit. Specify `request_body` explicitly when a handler needs the
raw request, for example to check the login rate limit before reading a
password. A handler returning an Axum `Response` still needs an explicit
success schema because the signature omits the payload type.

Use the resource's ID alias in handlers, commands, queries and stored rows.
For example, `UserId` is `Id<UserRecord>`. A credential belongs to a
`UserId` and has its own `CredentialId`. Use `Id<T>` in shared code only
when the same operation works for any resource. The record type needs no
extra traits. Serde and SQLite read and write the same 22-character
base64url text for every role.

Let the field or function signature select the ID type when parsing input.
Keep that type through the lookup. For example, listing a pool's members
takes a `PoolId` and a `PageRequest<AddressId>` because the cursor names
the last address. For traffic, the `scope` parameter selects the type of
`id`. A well-formed ID can still identify a missing resource. Check existence,
ownership and the current revision at the relevant boundary.

Derive `ToSchema` on Serde payloads and `IntoParams` on query parameters.
The exporter supplies the common `Id` schema for `{id}` and `{resource}`
unless the route declares a different parameter, such as an alert sequence.
Use `Name` for display names and `Revision` for positive SQLite versions.
A `Sequence` can also represent zero. Use `Counter` for the full unsigned
64-bit range.

Mark a nullable field as required when a missing key has a different meaning
from `null`. For example, `OwnerInput` requires `controller_node_id` even
when the caller is taking back local control. Keep shared protocol metadata
in `src/manage/contract/base.json` and cross-field conditions in
`constraints.json`.

After changing a browser endpoint or its data model, run both commands in
`web/` with the Rust toolchain and npm dependencies installed.

```sh
npm run contract
npm run check:contract
```

The first command runs the API-only build and updates `src/api/generated.ts`.
Include this file with the API change. The second command checks for drift
without writing files. Ordinary frontend builds use the checked-in file.

Use `Schema<"User">` for a named model. For a request, select types by path
so callers can follow changes to Rust generics.

```ts
type UserFilters = Query<"/proxy/users">;
type UserList = ReadResult<"/proxy/users">;
type AddressSnapshot = ReadResult<"/proxy/addresses/{resource}">;
type Edit = Body<"/proxy/changes">;
type Receipt = WriteResult<"/proxy/changes">;
const pageSize = queries["/proxy/users"].limit.default;
```

Read field constraints from `schemas` and shared limits from `limits`.
The client validates response JSON against the exported schemas and checks
relationships to the requested node, revision or cursor. Use `useSessionRead`
for a page snapshot. Keep writes separate so refreshing after a lost response
only reads the current state.

## Release checks

The repository has local helpers for proxy, API and Web packages, matching-host
CLI checks and selected loopback runtime checks. They validate archive membership,
checksums, feature dependencies and the source package used to build them.
Their artifacts are build checks, not signatures or a published release.

Use `.github/release_profiles.py --help` and `.github/cross_artifacts.py --help`
for local selection. Cross builds use the pinned Rust, Zig and cargo-zigbuild
versions in the release workflow. Choose only the target and profile you intend
to verify rather than assuming a cross build also exercised its runtime.

## Organize source modules

The management implementation lives in `src/manage.rs` and `src/manage/`, matching
the `vproxy manage` command. Its Cargo feature remains named `management`.
Keep methods on the same coordinator together and shared response types in
`manage/views.rs`.

For a proxy operation that works locally and on a registered target, define
the route once in `manage/api/scope.rs` or a router it includes. Catalog reads
in `manage/api/catalog.rs` pair a database query with its typed node request.
Direct edits use `Input<Edit>` in `manage/changes.rs`. A policy edit defines its
result through `PolicyEdit::Output` and records the audit entry in the same
transaction. Automation only accepts `Input<UserChange>`. See the
[node request examples](nodes.md#apply-a-remote-change) and
[automation workflow](automation.md#automate-user-changes).

Use `name.rs` as a module entry; this project does not use `mod.rs` files.
Keep a `name/` directory only when it contains actual child modules.
Put unit tests in inline test modules in the corresponding source file rather
than separate `tests.rs`, `*_tests.rs` files or test-only directories.
Remove directories that become empty after moving their tests.

Changes should preserve module visibility, feature gates and platform-specific
behavior. Keep generated data, runtime state and credentials outside `src/`.
