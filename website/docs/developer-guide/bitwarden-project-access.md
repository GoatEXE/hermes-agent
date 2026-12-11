# Bitwarden Password Manager project access

The Bitwarden row under **Settings → Passwords & Logins → Password managers** uses
Bitwarden **Password Manager** (`bw`), not Bitwarden Secrets Manager (`bws`). The
[Secrets Manager startup integration](../user-guide/secrets/bitwarden.md) is a separate feature.

This feature stores **metadata and explicit project grants**. The built-in Settings
consumer is a fixed **local authentication diagnostic**: it confirms password retrieval
and internal use only, **not remote credential validity**. A separate, optional plugin
can use the [project-secret command broker](#optional-project-secret-commands).
A project grant alone does **not** enable shell execution: the plugin and its explicit
host-execution opt-in are also required. No new stock model tool is registered.
Browser login listing, origin checks, fills, and approvals are unchanged; these grants
neither restrict nor authorize browser filling.

## Dependency provisioning and detection

Supported bundled desktop installations include the pinned Bitwarden Password Manager
CLI (`bw`) through Hermes's package manager. Source setup provisions it as a required
tool on supported targets. Users do not need to install it separately, change their
shell PATH, or set `vault.bitwarden.binary_path` for the standard installation.
When the tool is missing, the existing password-manager row offers **Install
Bitwarden CLI**. This explicit action uses the same pinned, hash-verified PM
package and refreshes detection; it does not run a shell installer, accept a
download URL, or modify the user's configured binary override.
The managed package uses the GPL OSS edition, with its license and corresponding
source pointer included. Its normal vault commands support this integration;
commercial-only device-approval commands are not part of the Hermes flow.

Detection and execution use the same resolver: an explicit `binary_path` override
is authoritative, existing PATH installations remain usable, and Hermes's selected
managed tool is discovered without a PATH requirement. A broken explicit override
is not silently replaced with another executable. Status checks only inspect
availability; they do not download tools, sign in, unlock a vault, or list items.

Provisioning the executable does not authenticate an account or grant access to
items. Account sign-in, unlock and project grants remain explicit user actions.
The `bws` Secrets Manager executable is not a substitute for `bw`. Unsupported
upstream architectures/libc variants remain declared PM gaps rather than claiming
that a different platform binary was tested natively.

Fresh installed-application acceptance must call `vault.sources` and require
Bitwarden to be detected without configuration in addition to checking an empty
`vault.bitwarden.items` snapshot. The cached metadata RPC alone does not prove
that the CLI dependency exists.
Acceptance also checks the bundled PM pin and runs that exact packaged executable's
`--version` in a separate private appdata directory. This catches a missing or
post-packaging-damaged executable without reading an account or invoking vault commands.

## Interactive gateway contract

These are interactive Settings RPCs in the existing legacy handler catalog. On the
canonical gateway's legacy fallback they require a full interactive grant; they are
not new canonical session capabilities. Older servers do not implement these RPCs;
clients must handle method-not-found rather than assume a new session capability.
All five accept the existing optional
`profile` selector and bind that profile's full runtime scope.

| Method | Parameters (apart from optional `profile`) | Result |
| --- | --- | --- |
| `vault.bitwarden.sync` | `{selection?: SourceSelection \| null}` | `{items: [{id, label, kind}], identity: string \| null, organizations: [{id, label}], collections: [{id, label, organization_id}], selection: SourceSelection \| null}` |
| `vault.bitwarden.items` | `{}` | Same metadata snapshot, read from the cache only |
| `vault.project_access.list` | `{project_id: string}` | `{item_ids: string[]}` |
| `vault.project_access.set` | `{project_id: string, item_id: string, enabled: boolean}` | `{item_ids: string[]}` |
| `vault.project_access.test` | `{project_id: string, item_id: string}` | `{success: boolean, operation: "local_auth_probe"}` |

Item IDs are namespaced `bw:<item-id>`. Supported kinds are `login`, `secure_note`,
`card`, `identity`, and `ssh_key`; deleted items and unknown types are omitted.
`identity` is a SHA-256 fingerprint of the exact server URL and account ID reported
by `bw status`, not the account ID or email. A fresh cache has `identity: null`.
Item names are intentionally visible metadata: do not put secret values in names.

`SourceSelection` has exactly three required fields:
`{organization_id: string | null, collection_id: string | null, personal: boolean}`.
Omitting `selection` preserves the current source; explicit `null` clears it. A fresh
sync discovers only organizations/collections and returns no items until a source
is chosen. An organization with `collection_id: null` includes all its items;
a collection narrows membership within that organization (Bitwarden collections
are the shared-folder picker, not personal folders). `personal: true` requires
both IDs to be null and explicitly opts into personal items. Organization/collection
IDs must match discovered metadata and the collection must belong to the organization.
Unknown keys, CLI filter strings, empty/unknown IDs, conflicting scopes, and non-boolean
personal values are rejected. Names are visible metadata, including source labels.

`sync` reuses the enabled `BitwardenLoginBackend` and its existing unlock token.
It explicitly runs fixed `bw sync`, `bw list organizations`, and `bw list collections`
commands. Only with a valid selected source does it run `bw list items`; it checks
organization AND collection membership locally before projecting the three allowed
item fields. CLI combined-filter semantics are not trusted. Status is checked around
refresh. Raw CLI JSON, notes, custom fields, usernames, passwords, TOTP seeds, and
attachment contents are never persisted by this feature or included in its responses.
Raw listing data is still transiently present in the Python/CLI processes during projection.

`items` does not invoke a CLI, discover backends, or check an account. It can show
stale metadata while offline, disabled, or locked. It is not an authorization
result. Sync and grant list/set/test run on the RPC worker pool, not the socket reader.
Operational denials use fixed sanitized messages (vault code `5095`), without CLI output,
exception text, traceback, or error data. The strict wire contract rejects unknown
parameter keys before dispatch (`4000`).

## Persistence and denial rules

The owning profile's `projects.db` stores the fingerprint, projected metadata and
grants. Project IDs must match real project primary keys exactly; slugs, paths and
synthetic sidebar groups are not accepted. Grants are default-deny, require a known
cached item, and use a strict JSON boolean. Foreign keys remove grants when an item
or project is deleted. A successful same-account refresh preserves grants to items
that still exist within the same source. The profile stores one account-bound source
selection; it never restores an older account's selection on switching back. Switching
sources (including clearing to null) clears all staged grants, even if an item would
belong to both scopes. Revocation is committed before the item refresh, so a subsequent
item-list failure cannot retain old grants. If a previously selected source disappears,
an omitted-selection refresh clears the source rather than widening to its organization.
A source revision fence rejects stale concurrent refreshes. The cache reader holds a
single SQLite read snapshot for identity, hierarchy, selection, and items.

The first access to an older all-vault cache deletes its cached items and grants and
starts with no selection. It does not expose that legacy cache or run the CLI. This
migration intentionally requires users to choose a source and grant items again.

Grant list/set verifies the current `bw status` identity before returning a grant
snapshot or changing it. A locked, disabled, missing, or unverifiable backend fails
closed. An observed account/server change clears cached items and all previous
grants before any subsequent refresh; revocation remains committed even if refresh
fails or a request still references an old item. Switching back does not restore
revoked grants. A mid-refresh account change is rejected without caching a mixed
snapshot. No CLI subprocess is held inside a database write transaction.

## Local authentication diagnostic

`vault.project_access.test` accepts only an exact project ID, namespaced item handle,
and optional profile. The handle must match `bw:[A-Za-z0-9][A-Za-z0-9_-]*` before
any CLI invocation; fixture IDs such as `bw:item-b` work, while leading options,
slashes and whitespace do not. No caller-supplied command, URL, callback or operation
is accepted. Only `login` items with a nonempty string password are eligible.

Before reading, the diagnostic requires a nonarchived project, explicit current
grant, enabled/unlocked backend, selected source, and matching live `bw status`
account/server fingerprint. It snapshots source revision, grant/archive revision,
and the existing profile-local lock generation. It retrieves the full current item
using fixed `bw get item <id>` (not the cached membership) and checks exact ID,
nondeleted login type, organization **and** collection membership. It extracts
only the password for consumption; all other item fields are discarded. “Current”
means the CLI's locally synced vault snapshot, not a fresh server-side permission
check. Remote item moves or permission changes may require **Sync metadata** before
the CLI reflects them; the diagnostic does not run `bw sync` or contact a remote
credential-validation service.

Authority is rechecked after fetching and immediately before internal use, then
again before returning the result. Grant insert/delete and archive transitions bump
a profile-local monotonic revision, so revoke/regrant and archive/unarchive cannot
resurrect an in-flight diagnostic. Lock/reunlock is fenced by the existing lock
generation. A change during internal consumption denies the result even though
internal use may already have happened. No database write lock spans a CLI call.
These are point-of-use checks, not an atomic transaction with external `bw` state.

The password keys two HMAC-SHA256 computations over one fresh random challenge;
`compare_digest` checks their agreement. **This is a self-consistency diagnostic:
`success: true` confirms retrieval and internal use only, not remote credential
validity.** This diagnostic performs no network authentication or arbitrary execution,
and exposes no general signer or secret-resolution RPC. No password, length, fingerprint,
challenge, signature, username, or raw CLI data is returned. The password/key locals
are dropped after use; Python does not guarantee memory zeroization. Because nothing
is injected into a page or model-visible output, the probe does not retain the
password in the browser-fill redaction registry. Process/JSON/consumer exceptions
are discarded without logging their text or traceback.

## Optional project-secret commands

The generic plugin API offers `ctx.list_project_secrets()` and
`ctx.run_secret_command(command, bindings, workdir=None, timeout=30)`. A separately
installed plugin can expose these as metadata discovery and `secure_bash` tools.
The plugin receives metadata or the filtered execution result, never a raw resolver
or a secret-valued environment dictionary. The stock terminal tool is unchanged.

The command broker derives the owning profile, live session and project from trusted
gateway state. The initial supported surface is a **native-local Desktop GUI session**
with the gateway's server-owned creation stamp. CLI, TUI-only, delegated and worker
sessions fail closed, as do remote-created GUI sessions. A caller cannot select authority by supplying a project or session ID,
changing the global project picker, or providing a different `workdir`. An explicit
working directory can only narrow execution within the session's authorized project.
The initial delivery type is a login item's password, bound to an explicitly named
environment variable. Other vault item types are not implicitly converted into passwords.

Host execution is disabled by default. The owning plugin must explicitly opt in through
`plugins.entries.<plugin-id>.settings.allow_host_execution`. This is a separate decision
from granting an item to a project. A sandbox-required policy is refused when no supported
sandbox is available; it must not silently fall back to host execution. Plugin-host
isolation, unsupported remote backends and unbound sessions are refused.

The execution lane is one-shot and foreground-only: it does not borrow the ordinary
terminal's persistent shell state or promote work to a background terminal. It uses a
fresh child environment with only the requested secret deliveries and a narrow set of
non-credential base variables. The broker does not place secret values in its shell
arguments, write them to delivery files, or export them to the Hermes parent environment;
scripts remain responsible for their own subprocess arguments and outputs. Output is bounded and
filtered for each run before it becomes plugin/model-visible; output overflow is withheld,
not spilled to a raw-output file.

Locking or changing access invalidates admitted executions. Admission and revocation
share a synchronization fence; cancellation must complete process-group teardown before
the corresponding access mutation acknowledges success. External vault changes still
depend on the Bitwarden CLI's locally synced state. Sync metadata after remote membership
changes rather than treating a cached source selection as a live server permission check.

**This is not a strict non-disclosure or operating-system sandbox guarantee.** A general
shell command receives the secret and can deliberately transform it, send it over the
network, write it to a file, or launch a descendant that escapes its original process
group. Literal and common-encoding output filtering is defense in depth, not a boundary
against hostile commands. Only enable host execution for trusted commands and trusted
in-process plugins. For a requirement that arbitrary agent instructions cannot expose
credentials, use a narrowly scoped internal consumer returning only a safe result instead.
Python also does not guarantee zeroization of secret-valued strings in memory.

## Explicit limits

Hermes profile metadata and unlock tokens follow the existing profile scope. This
change does **not** isolate the Bitwarden CLI's own on-disk login/server state.
The existing CLI data-directory/environment behavior is unchanged; concurrent
external login/server changes cannot be made atomic by these metadata RPCs. They
must not be treated as a secret-execution security boundary.

The Settings diagnostic does not establish that a credential authenticates with a remote
service. The optional command broker is a different, explicitly enabled capability, not
an expansion of that diagnostic's contract. Neither lane isolates secrets from hostile
code already running in the Hermes process; the existing `SECURITY.md` threat model
remains unchanged.
