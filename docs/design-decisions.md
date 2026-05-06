# Design Decisions

## Credential storage

### Login passwords (MCP_AUTH_USERS)

Stored in the `.env` file and held in-memory as a plaintext map. Never written to bbolt or any persistent store.

Bcrypt is not used because anyone with access to the `.env` file already has the passwords. The in-memory map is the only other copy. Process memory dumping is outside the threat boundary for this deployment model.

### Client secrets (MCP_CLIENT_CREDENTIALS)

Persisted to bbolt as SHA-256 hashes. The plaintext is cleared from the config struct after hashing at startup.

SHA-256 was chosen over bcrypt because these are machine-generated secrets with high entropy (operators should use long random strings). This matches the pattern used by GitHub (personal access tokens), Stripe (API keys), and similar production systems for machine-to-machine credentials.

Bcrypt would protect against low-entropy secrets but adds the `golang.org/x/crypto` dependency and approximately 100ms of CPU time per authentication request. For high-entropy random secrets, SHA-256 is computationally infeasible to brute-force offline (256 bits of search space).

## Token design

### Access tokens

32 random bytes, hex-encoded (256 bits of entropy). 1 hour expiry. Bound to a resource (server URL) per RFC 8707.

### Refresh tokens

32 random bytes, hex-encoded. 30 day expiry. Single-use with rotation: consumed on use, new token pair issued. Bound to the issuing client_id to prevent cross-client token theft.

### Authorization codes

32 random bytes, hex-encoded. 5 minute expiry. Single-use (consumed on exchange). Bound to client_id, redirect_uri, PKCE challenge, and resource.

## Authentication flows

### Authorization code (interactive)

PKCE is mandatory, S256 only. The plain challenge method is not supported.

The login form includes a CSRF token bound to the specific client_id and redirect_uri to prevent cross-site form submission and cross-client CSRF reuse.

### Client credentials (headless)

Only available to pre-configured clients from `MCP_CLIENT_CREDENTIALS`. Cannot be obtained through dynamic client registration. Pre-configured clients cannot use the authorization_code flow. Grant types are mutually exclusive between the two client types.

No refresh token is issued for this grant type (RFC 6749 Section 4.4.3). The client already holds credentials to re-authenticate, so a refresh token would only widen the attack surface: a leaked refresh token would grant 30 days of access without needing the client secret. Clients should re-authenticate with their credentials when the access token expires.

## Rate limiting and lockout

### Token endpoint

Per-IP sliding window: 5 failed attempts per minute. Per-client_id lockout: 10 consecutive failures triggers a 15 minute lock. Lockout resets on successful authentication.

### Login endpoint

Per-IP sliding window: 10 failed attempts per 5 minutes.

### Registration endpoint

Global rate limit: 10 registrations per minute.

### Reverse proxy limitation

All rate limiters use `r.RemoteAddr` to identify the client IP. Behind a reverse proxy (including Tailscale Funnel, the recommended HTTPS setup), all external clients appear as the proxy's IP address. This collapses per-IP rate limits into a single global bucket.

The standard fix is reading `X-Forwarded-For`, but this introduces spoofing risk. An attacker sending requests directly to the server (bypassing the proxy) can forge the header to bypass rate limits or poison another client's rate limit budget.

For the target deployment model (single user, private network or Tailscale), the shared bucket is acceptable. The per-client_id lockout on the token endpoint still provides per-client protection regardless of IP. If multi-user deployments become a priority, proxy-aware IP extraction with a configurable trusted proxy count should be added.

## Scope enforcement

Scopes are not implemented. All authenticated requests get full vault access. The server metadata endpoints do not advertise any scopes.

This is a single-purpose server with one resource (the vault). Per-scope enforcement adds complexity without meaningful access control benefit today. Scopes were previously advertised for forward compatibility but removed to avoid false promises.

## API key authentication

API keys use a `vs_` prefix followed by 64 hex characters (32 bytes of entropy). The prefix lets the middleware distinguish API keys from OAuth Bearer tokens without needing a separate header.

Keys are stored as SHA-256 hashes in bbolt, using the same rationale as client secrets: high-entropy machine-generated credentials. On startup, keys from `MCP_API_KEYS` are registered and stale keys (removed from config) are purged via `ReconcileAPIKeys`.

The API key user ID is an arbitrary non-empty string for audit logging. It does not need to exist in `MCP_AUTH_USERS`. This is consistent with how `client_credentials` tokens use `ClientID` as `UserID`.

## Token storage

Access and refresh tokens are stored in bbolt as SHA-256 hashes. Raw token values are never persisted. The in-memory map is keyed by hash for O(1) lookup during validation. Old bbolt entries that contain raw tokens are migrated on load (hashes are computed and raw values cleared).

## Client registration

### Dynamic registration (RFC 7591)

Allowed grant types: `authorization_code` and `refresh_token`. Requests for `client_credentials` are rejected at registration time. Maximum 100 registered clients to prevent unbounded growth from unauthenticated registration requests. Client IDs are 16 random bytes, hex-encoded.

### Pre-configured clients

Registered at startup from `MCP_CLIENT_CREDENTIALS`. These bypass the 100 client cap since they are operator-managed. Stored with a SHA-256 hashed secret and the `client_credentials` grant type.

## Advisory locking

vault-sync coordinates with external writers (e.g. `git rebase` invoked from a Claude Code Stop hook) through opt-in POSIX `flock(2)` advisory locks. Disabled by default; enabled per-deployment via `VAULT_SYNC_LOCK_FILE=<path>` or `VAULT_SYNC_LOCK=true`. When unset, behavior is byte-identical to releases prior to this feature — no `flock` calls, no overhead.

The motivating scenario is a `git rebase --autostash` against the vault directory: the autostash temporarily stashes uncommitted edits, vault-sync's fsnotify watcher observes the transient delete and propagates it to the Obsidian Sync server, the unstash restores the file locally — but the delete has already shipped to other devices.

### Lock discipline

vault-sync does not hold a lock in steady state. It acquires shared (`LOCK_SH`) around every read of vault content and exclusive (`LOCK_EX`) around every write, releasing immediately after the operation. External writers follow the same discipline:

- Reads → `flock --shared <lock-file> -- <command>`
- Writes → `flock --exclusive <lock-file> -- <command>`

This composes cleanly with the existing `flock(1)` shell utility and with Go's `syscall.Flock` (or `LockFileEx` on Windows).

### Per-file granularity

Each read or write operation acquires its own lock. Bulk operations (e.g. applying a remote sync delta that touches 50 files, the MCP `vault_delete` batch tool) are an exception: they acquire one lock for the whole batch since they are a single logical operation. Per-file granularity in the common case keeps external writers' lock-acquisition windows small; batched locks for explicit batch operations avoid pointless syscall overhead.

The single MCP `vault_search` operation also takes one shared lock for the whole search rather than per-file, because the ripgrep subprocess does not consult flock; gating the entire subprocess invocation behind a shared lock is the only way to coordinate it.

### Watcher: try-lock and stat-after-release

The fsnotify watcher's main goroutine never blocks on the advisory lock. Its periodic ticker performs a *non-blocking* shared acquire (`TryRLock`); if the lock is held exclusively by an external writer, the tick is skipped and pending events stay buffered for the next tick. This avoids backing up the inotify event queue while a long-running external writer holds the lock.

Crucially, when the ticker eventually does acquire the shared lock, it reconciles each pending event against the **post-release filesystem state**, not against the buffered event itself. The fsnotify event is treated as a "files possibly affected" hint; the propagated content is whatever the file holds *now*. This is what kills the autostash bug: even though the watcher saw a `Remove` event during the rebase, by the time it stats the file, the unstash has already restored it, so the delete never propagates.

Reconciliation always re-stats: an autostash + unstash sequence collapses to a `Write` event, a genuine delete remains a delete, and a delete-then-rewrite arrives as a single write of the final content.

### Scope: MCP and read-then-write operations

The MCP server's `vault_read` / `vault_search` tools take shared locks; `vault_write` / `vault_edit` / `vault_delete` / `vault_move` / `vault_copy` take exclusive locks. `vault_edit` (read-then-write) takes an exclusive lock for the whole operation rather than upgrading from shared to exclusive — simpler reasoning, bounded duration. The MCP path and the sync-side local-disk path are separate code paths (`internal/vault.Vault` and `internal/obsidian.Vault` respectively), and both wrap their I/O methods in the locker. The same `Locker` instance is shared across them so MCP and sync-apply mutually exclude as expected.

### Failure modes

- **Lock file deleted mid-run**: not handled specially. `flock(2)`'s lock is bound to the open file description, so vault-sync's already-acquired lock survives the unlink. New external acquirers using the path get a different inode and effectively see no coordination — but this is operator error and recovering automatically would mask a misconfiguration. A warning is logged on the next acquire failure and that is the extent of vault-sync's involvement.
- **Filesystem doesn't support `flock`** (e.g. some network filesystems): vault-sync probes at startup with a non-blocking shared acquire. If the kernel returns `ENOLCK`, `EINVAL`, or `EOPNOTSUPP`, vault-sync refuses to start with a clear error rather than silently no-opping a feature the operator explicitly opted into.
- **Configurable timeout for blocked acquires**: not implemented. Default is wait-forever per POSIX `flock` semantics. Adding a timeout later is non-breaking.

### CLI flags vs. environment variables

The feature spec referenced `--lock-file` and `--lock` CLI flags. vault-sync's existing config surface is exclusively env-var-based (`caarlos0/env`); introducing `flag.Parse()` for two new options would make them the only flag-parsed config in the binary, which is inconsistent. The feature ships env-var-only (`VAULT_SYNC_LOCK_FILE`, `VAULT_SYNC_LOCK`) and matches the spec's behavior exactly. Adding CLI flags later would be a separate cross-cutting change.

### Implementation: `internal/locking`

A small `Locker` interface is defined in `internal/locking/locking.go` with two implementations: a noop locker (returned by `Noop()` when the feature is disabled) and a `flock(2)`/`LockFileEx` locker (returned by `NewFile` with `ModeFile` or `ModeDir`). The polymorphic dispatch lets every I/O call site take a `Releaser` unconditionally — no `if locker == nil` branches sprinkled through the vault types.

The unix and windows implementations live in build-tagged files (`locker_unix.go`, `locker_windows.go`). On Windows, `ModeDir` is rejected at construction; `VAULT_SYNC_LOCK=true` is rejected at config validation on Windows so the error fires before any file I/O begins.

`gofrs/flock` was considered but ultimately not adopted — the abstraction we need is small (~80 LOC per platform) and avoiding the dependency keeps the project's conservative direct-dep posture intact.
