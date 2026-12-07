# Architecture

This document describes the technical design of go-pkceflow and its companion wrapper wails-pkceflow.

## Module Structure

Two separate Go modules in separate repositories:

```
go-pkceflow                         Core library (framework-agnostic)
  pkceflow.go                       Client, New(), Login, Logout, AccessToken, TokenFn
  config.go                         Config struct, validation, defaults
  interfaces.go                     AuthFlowHandler, TokenPersistence, EventEmitter
  errors.go                         Sentinel errors, AuthError type
  state.go                          TokenState, AuthStatusResult
  refresh.go                        Token refresh (single-shot + background loop)
  options.go                        Functional options (WithLogger, WithTokenPersistence, WithEventEmitter, WithHTTPClient)
  claims.go                         ID token claims decoding (Claims, DecodeIDToken)
  desktopflow/                      Localhost callback broker + system browser (implements AuthFlowHandler, LogoutFlowHandler)
  mobileflow/                       Correlated handler for deep link callbacks
  filestore/                        Optional AES-256-GCM file persistence
  eventbus/                         DeferredEventBus, NoopEventBus utilities
  oidctest/                         FakeIDPServer, test doubles, assertion helpers

An OS-keyring-backed TokenPersistence is a possible future backend. Because
storage is behind the TokenPersistence interface, adding it later is additive
and does not break the API.

wails-pkceflow                      Wails v3 wrapper (depends on go-pkceflow)
  wailspkceflow.go                  Options, AuthService, lifecycle, deep-link subscription
  emitter.go                        Core EventEmitter -> Wails application events
  result.go                         Frontend-safe AuthResult mapping
  claims.go                         Frontend-safe ID token claims DTO
  examples/wails-desktop/           Runnable app with a safe bound delegator
```

## Core Interfaces

The library is built around a small set of focused interfaces:

**AuthFlowHandler** -- Handles the application-facing part of the OAuth flow
(opening a browser and returning the callback). On mobile, the OS/framework
bridge remains responsible for passing its launch URL to `mobileflow.DeliverURL`.
- `StartAuthFlow(ctx, authURL) (callbackURL, error)` -- Opens auth URL, returns the callback URL with code+state
- `RedirectURI() string` -- Returns the redirect URI registered with the IdP

**LogoutFlowHandler** (optional) -- Extends a handler to support RP-Initiated Logout with a separately registered post-logout redirect URI.
- `StartLogoutFlow(ctx, logoutURL) (callbackURL, error)` -- Opens the end-session URL, returns the post-logout callback URL
- `PostLogoutRedirectURI() string` -- Returns the post_logout_redirect_uri (empty means "reuse the login redirect URI")

When a handler does not implement this interface, `Logout` falls back to `StartAuthFlow` with the login `RedirectURI` and a fresh `state`, which covers IdPs that reuse one URI for both. The desktop handler implements it and lets callers set a distinct logout path via `SetLogoutURI` / `SetLogoutPath`.

**TokenPersistence** -- Stores and retrieves encrypted token state.
- `Save(TokenState) error`
- `Load() (TokenState, error)`
- `Delete() error`

`Load` distinguishes absent or successfully retrieved malformed content (zero
state, nil) from operational storage failures (zero state, error).
`Client.RestoreSession` preserves that error boundary as `(restored, error)`;
an error never replaces the current in-memory generation. `restored` describes
non-zero state restoration, while `AuthStatus` decides validity and grace.

**EventEmitter** -- Notifies the application of auth state changes.
- `Emit(event string, data any)`

## Desktop callback broker

The desktop handler does not spin up a fresh listener per flow. Instead a single
reference-counted **broker** binds the loopback port lazily on the first flow and
serves every in-flight flow from one mux. Each flow registers a one-shot waiter
keyed by `path + state`; an incoming callback is routed to the matching waiter,
so concurrent handler users never collide on the port and a callback only
resolves the flow that started it. This concurrency remains available to
independent Clients and direct handler users; one Client applies the lifecycle
ordering described below. Unmatched or stale callbacks get the same success page
as matched ones, so a local process cannot probe for live flows. The port is
released a short grace period after the last flow clears.

For `localhost`, the broker binds both `127.0.0.1` and `[::1]` (succeeding if at
least one binds) so a callback is captured regardless of how the OS resolves the
name. It never binds a wildcard address.

## Client lifecycle ordering

Each Client also admits one current OIDC discovery operation. A newly admitted
`Init` cancels and supersedes the previous operation on that Client, while a
call whose context is already canceled is not admitted. Discovery network work
runs without Client locks. Before committing the provider, verifier, OAuth2
configuration, logout endpoint, and refresh wakeup as one snapshot, `Init`
rechecks both operation ownership and cancellation under the Init commit lock.
Only a discovery failure that is current and not canceled at its result fence
emits `oidcauth:init-failed`; calls that lose that fence leave the previous
snapshot and event stream unchanged.

Each Client admits one current login/logout operation identity. A newly admitted
Login or Logout cancels the previous operation; overlapping Logout calls are the
exception and coalesce. Login checks that identity and its context inside the
same critical section that commits token state, persistence, and
`oidcauth:logged-in`; a late callback or token response therefore cannot
resurrect a session after Logout. A pre-cancelled Login and a Login attempted
before successful discovery are rejected before admission and do not disturb an
active operation.

Logout is the local security boundary. It atomically supersedes an older Login,
clears memory, attempts persistent deletion, and queues `oidcauth:logged-out`
before any RP-Initiated Logout browser round trip. It then revokes the refresh
token (RFC 7009) when discovery advertised an endpoint, still ahead of the
browser round trip because that round trip is user-interactive and unbounded.
Revocation holds no state or persistence locks, is bounded by its own short
timeout, and is skipped when a newer Login has already superseded the logout -
on providers whose refresh tokens are session-bound, revoking the old token
could otherwise tear down the session that Login just established. Concurrent Logout calls
coalesce so only one local event and one provider round trip are attempted. A
newer Login can cancel a pending RP callback wait, but it cannot recall a logout
page already opened at the provider.

A narrow, context-aware permit serializes only calls into one Client's flow
handler. This lets a cancelled mobile waiter unregister before its replacement
starts. Token exchange, persistence, event delivery, and local logout do not hold
that permit. Separate Clients have separate operation identities and permits.

Framework adapters can apply stricter UX rules. `wails-pkceflow`, for example,
rejects a second frontend command as `flow_in_progress`; core ordering remains
the correctness layer for direct Client calls and other integrations.

## Persistence durability and recovery

A successful Login or verified refresh first installs a new semantic
`stateRevision`, then calls `TokenPersistence.Save` while holding the state
commit lock. If Save reports an error, the in-memory generation remains
authoritative. Rolling back could restore a refresh token that a rotating
provider has already invalidated.

The failed revision is marked dirty without copying its tokens into retry
metadata. While `StartRefreshLoop` is active, a separate local supervisor
retries Save after 1, 2, 4, and later seconds, capped at one minute. Each retry
claims the exact revision, acquires the state commit lock, rechecks the claim,
and holds that lock through Save. A newer Login or refresh therefore persists
after an older in-flight retry, while Logout invalidates queued work and runs
Delete after any retry already in progress. Recovery never repeats a token
grant, advances the revision, or emits another auth event.

Save errors have an indeterminate publication outcome: a backend can fail
before writing, after publishing the replacement, or after removing an
unreadable old value. Until a retry returns nil, a new process may restore the
old state, the new state, or no state. An old rotated refresh token may be
rejected, after which normal grace and explicit Login policy apply. The
Client never compensates with Delete, never rolls memory back, and never forces
browser Login.

Before a refresh request is sent, the attempt saves the current generation with
`TokenState.RefreshInFlight` set, under the state commit lock and only if the
generation is still current. The marker exists only in storage: `RestoreSession`
strips it from the loaded state and, when the restore installs a new
generation, marks that generation inconclusive instead, as an attempt that lost
its response does in memory. A Client that already held the generation saved
the marker itself and keeps its own record of what its attempts learned. The
next Save of a new generation (a refresh, a refused session, Login) clears the
marker, and Logout deletes it. After a session-integrity failure the generation
is saved again without it, because the provider answered, but only while
storage still holds that generation marked; a failed Save there goes through
the ordinary Save recovery. Any other failed attempt leaves the marker. Once a marker Save succeeds, or a restore loads a marked
generation, later attempts for that generation skip the Save. A successful
marker Save also clears that generation's pending Save recovery, since the
store now holds the generation and a retry would erase the marker. The marker is
not saved when storage shows that another Client sharing it has moved on:
storage holds a demonstrably newer refresh token, or no refresh token although
this generation's own Save succeeded (a Logout or refusal elsewhere). Writing
then would overwrite a live token or restore an ended session, so the request
is sent unmarked, as before the marker existed. If the marker Save fails, the
request is not sent and the attempt fails as a temporary error.

`TokenPersistence` implementations must round-trip every exported `TokenState`
field. `oidctest.CheckStoreRoundTrip` verifies that by reflection, so it also
covers fields added later.

`StopRefreshLoop` pauses queued recovery but cannot interrupt a synchronous
TokenPersistence call already in progress. Pending state survives a later
Start. Persistence methods must be synchronous and idempotent; one Client's
locking does not order two active Clients sharing the same storage namespace.
Arbitrary backend errors are not included in logs because they may contain
credentials.

Logout also installs a private in-memory tombstone after clearing state and
invalidating Save recovery. `RestoreSession` cannot reload tokens into that
same Client, even when Delete failed and storage still contains them. The
tombstone cannot survive process restart, so failed Delete retains the
documented uncertain restart behavior.

## Reading ID token claims

`Client.Claims()` decodes the current session's ID token into a `Claims` struct
(standard OIDC claims plus a `Raw` map for provider-specific fields). The
signature is not re-verified by `Claims`: go-oidc already verified the token
during login or refresh, so this only inspects an already-trusted token. A
refresh response may omit `id_token`, in which case the previously verified
token is retained. If a refresh includes one, it is verified and must keep the
same non-empty `sub` claim. Access tokens are never decoded because they are
opaque to clients per RFC 6750.

If the provider's signing keys cannot be fetched to verify a refreshed ID token,
that token is discarded unread and the previously verified one is retained,
while the refreshed access and refresh tokens are committed. They are
authenticated by TLS to the token endpoint, not by the ID token, and claims are
never taken from a token that was not verified. If the keys are fetched and the
signature matches none of them, the refresh still fails closed. go-oidc's
`IDTokenVerifier.Verify` flattens the key set's error, so the verifier Init
commits is built like `provider.Verifier` but over a key set that records a
key-fetch failure before the error is flattened.

## Auth Flow (PKCE S256)

1. Client generates PKCE verifier + S256 challenge
2. Client generates 32-byte random state and 32-byte random nonce (base64url)
3. Client builds authorization URL with challenge, state, nonce, scopes, extra params
4. AuthFlowHandler opens URL in system browser and waits for callback
5. Client validates state (constant-time compare), checks for error params
6. Client exchanges the authorization code with the PKCE verifier, sending the
   public `client_id` in the form body without a secret or HTTP Basic probe
7. Client validates the ID token issuer, audience, signature, and expiry via
   the discovery JWKS
8. Client validates the ID token `azp` (authorized party) claim when present,
   and requires it when the token carries more than one audience
9. Client validates the ID token nonce claim (constant-time compare)
10. Client persists token state and emits the logged-in event

## Token Lifecycle

`AuthStatus` is computed from the in-memory `TokenState`:

- `Valid` means the access token expires more than 30 seconds from now.
- `GraceMode` means the token is no longer valid but the configured grace
  period, measured from the last successful login or refresh, has not ended and
  the provider has not refused the refresh token (unless
  `RefusalKeepsGrace` is configured).
- `CanUseApp` is `Valid || GraceMode`. Grace controls application usability; it
  does not make an expired access token acceptable to an API.
- `NeedsLogin` means the provider refused the refresh token under
  `RefusalKeepsGrace` and the session is still usable. It implies `CanUseApp`.

`AccessToken` returns a valid token immediately. Inside the 30-second expiry
buffer it attempts one refresh when discovery is initialized and a refresh
token exists. If a normal refresh error occurs, it may return the previous
token while grace is active; that decision is made against the current token
generation, not the one sampled before the refresh. A session-integrity failure
always fails closed, even during grace, and so does a provider refusing the
refresh token itself.

The background refresh supervisor uses the token's original lifetime
(`ExpiresAt - LastAuthAt`) as a DHCP-style schedule:

1. it makes no eager request merely because the loop started;
2. the first attempt occurs when 50% of the original lifetime remains;
3. temporary failures retry when 25%, 12.5%, and later halving fractions
   remain, with at least 10 seconds between failed attempts;
4. a successful refresh starts a new schedule from the returned token state;
5. no background request starts at or after the actual access-token expiry.

If the next legal retry would be at or after expiry, that token generation is
parked. The supervisor stays alive and waits for newer Login, RestoreSession,
or successful on-demand refresh state. Parking does not clear tokens, launch
Login, or emit `oidcauth:session-expired`; `AuthStatus` and the configured grace
period continue to decide whether the app is usable.

A refused client registration (`invalid_client`, `unauthorized_client`) also
parks that generation immediately, because retrying cannot help. The supervisor
emits `oidcauth:session-expired` once when grace is disabled or exhausted,
without making more network attempts while grace remains.

A refused *credential* (`invalid_grant`) is handled differently, because the
provider was reachable and gave an authoritative answer about the token. The
Client replaces the generation with a refused session: the ID token is kept, so
`Claims` still names the user, and every credential and timestamp is dropped, so
grace has no anchor and the supervisor parks with nothing to refresh. That state
is persisted, so the refusal survives a restart — the in-memory park alone did
not, which let a revoked account regain a grace window on every launch.
`oidcauth:session-expired` is emitted with the state commit, so it does not
depend on a running supervisor. A refusal is treated as inconclusive, and grace
is kept, when an earlier attempt for the same generation never learned the
provider's answer (its request may have reached the provider, and no OAuth
error code came back), or when stored state holds a
demonstrably newer refresh token; both indicate refresh-token rotation rather
than revocation. An inconclusive refusal is handled like a refused client
registration above: nothing is committed, the generation parks, and the
supervisor emits the event at grace end, so that event is deferred while the
loop is stopped. An attempt that never learned the answer is also recognized
after a restart: the generation is saved marked in flight before its request is
sent (see Persistence durability and recovery), and `RestoreSession` marks a
generation restored with that marker inconclusive. Whether the request
may have reached the provider is read from `net/http/httptrace`. An attempt
counts as never sent only when no request headers were written and either
net/http's own `Transport` asked for a connection, or the error is a dial or DNS
failure. An unreachable provider therefore does not soften a later refusal. Any
other `RoundTripper`, including a wrapper around `http.Transport`, may fire some
hooks and not others, so it is judged by the error type alone and fails safe.

What each refresh failure means is decided in one function,
`refreshFailureDisposition`, which #99's classification refinements extend with
new rows. A superseded refusal is checked first, under both policies, and parks
as above. Otherwise a refusal while grace remains, conclusive
or not, commits a needs-login generation: the refresh token is dropped,
`NeedsLogin` is set, and the access token, ID token, `ExpiresAt` and
`LastAuthAt` are kept, so grace continues on its clock. It is persisted, and
`oidcauth:reauth-required` is enqueued with the commit. When the store holds no
refresh token although this generation's own Save succeeded, the needs-login
generation is held in memory only, because writing a usable session there would
undo another Client's Logout. `AccessToken` returns the access token of a needs-login
generation only while it is valid. The supervisor, before its Init check, waits
for that generation's grace end and then commits the refused session, which
emits `oidcauth:session-expired` once and survives a restart. That commit
writes the store only while it still holds the generation, or the generation's
own Save is still pending and the store holds nothing newer, or the store
cannot be read. With no grace left the refusal is decided as under the default
policy.

A refresh attempt is detached from its callers. Once started, it runs until the
provider answers or its own deadline (two minutes) passes, even if every caller
stops waiting or the supervisor is stopped, paused, or replaced. A later caller
for the same generation joins it rather than starting a second request. Cutting
the request short would spend a rotating refresh token without delivering its
replacement.

A session-integrity failure parks and emits immediately despite grace, and the
affected generation fails closed in `AccessToken` and `AuthStatus`.

Every deadline above is a wall-clock instant. Go timers run on the monotonic
clock, which on Linux and macOS stops while the computer sleeps, so the
supervisor never waits more than five minutes before re-reading the wall clock.
A refresh threshold, persistence retry, or grace-end `oidcauth:session-expired`
that fell due while a laptop slept runs within five minutes of waking, rather
than late by the time spent asleep. The validity and grace checks in
`AccessToken` and `AuthStatus` compare wall-clock time too, so a session is
judged the same after a sleep as after a restart.

Stopping and restarting the loop does not reset a generation's refresh retry
stage, terminal disposition, or pending persistence recovery. Token state with
missing or inconsistent lifetime timestamps has no safe background refresh
schedule; persistence recovery remains independent of token expiry metadata.

Every successful refresh emits `oidcauth:token-refreshed`, including a refresh
triggered synchronously by `AccessToken`. A later persistence retry emits no
duplicate event.

## Platform Integration Map

| Platform | AuthFlowHandler | TokenPersistence | Notes |
|----------|----------------|------------------|-------|
| Linux | desktopflow (localhost + xdg-open) | filestore | Encrypted file in user config dir |
| macOS | desktopflow (localhost + open) | filestore | Encrypted file in user config dir |
| Windows | desktopflow (localhost + start) | filestore | Encrypted file in user config dir |
| iOS | mobileflow (callback correlation) | filestore (app sandbox) | Application configures links/browser session; native host or completion handler delivers the URL |
| Android | mobileflow (callback correlation) | filestore (app sandbox) | Application configures links; native host delivers the intent URL; sandbox uses kernel UID isolation |

An OS-native credential store (keyring/Keychain) may be added later as an
additional TokenPersistence implementation without changing the core API.

## Security Model

- PKCE S256 only (never plain)
- State parameter: 32 bytes from crypto/rand, compared with subtle.ConstantTimeCompare
- Nonce parameter: 32 bytes from crypto/rand, always sent and validated against the ID token nonce claim with subtle.ConstantTimeCompare (OIDC replay protection)
- Tokens never logged at any level
- Public-client token requests send `client_id` in the form body and never send
  a client secret or probe HTTP Basic authentication
- Localhost server binds loopback only (127.0.0.1, and [::1] for the localhost host), never a wildcard address
- File-based token encryption: AES-256-GCM with random nonce per write
- Key derivation: SHA-256(appID + machineID); fallback to persisted random key file
- Redirect URIs: loopback on desktop; claimed HTTPS is preferred on mobile,
  with registered private-use schemes supported at weaker interception
  resistance
- A refreshed ID token is used only once verified, and cannot silently change
  the session subject. A refresh that omits its ID token, or whose ID token
  cannot be checked because the signing keys are unavailable, keeps the previous
  one; its access and refresh tokens rest on TLS to the token endpoint
- Logout makes a best-effort RFC 7009 revocation of the refresh token when the
  provider advertises an endpoint, so a copy of the token store taken before
  logout stops being redeemable. Already-issued access tokens are unaffected and
  live to their own expiry. Because local state is cleared first, a revocation
  that fails leaves the token valid at the provider and no longer revocable by
  anyone, so provider-side session expiry remains part of the threat model. The
  endpoint must be absolute, free of credentials or a fragment, and HTTPS unless
  the issuer itself is plaintext, and redirects are never followed, so a
  discovery document cannot redirect a refresh token to another host
- ID token `azp` is validated on login and refresh: go-oidc only checks that the
  client ID appears in `aud`, so a token issued to another client, or a
  multi-audience token naming no authorized party, would otherwise be accepted
- Extra parameter maps cannot override library-owned OAuth/OIDC/PKCE fields or
  introduce a client secret

Token storage security model: the included filestore encrypts tokens with
AES-256-GCM and relies on verified POSIX mode bits, a caller-private inherited
Windows ACL, or the application sandbox on mobile. `NewDefault` uses the normal
per-user configuration tree; callers passing an explicit Windows directory to
`New` are responsible for its ACL because Go file modes do not configure DACLs.
Explicit store directories must support same-directory hard links for fallback
key publication and same-directory rename replacement for token saves.
This is sufficient for typical OIDC tokens and keeps the default dependency-free
and CGo-free. Consumers needing stricter handling (an OS keyring or Keychain, a
hardware-backed keystore, or a secure enclave) implement the
`TokenPersistence` interface and inject it via `WithTokenPersistence`; no other
change is required. An OS-native store may also be added to the library as an
additional backend later without breaking the API.

## Provider Status

| Provider | Project status | Notes |
|----------|----------------|-------|
| Keycloak | Manually validated | Linux and Windows: login, exchange, repeated refresh, logout. RFC 7009 revocation validated against 26.0.8, including that a public client is accepted with `client_id` alone and that `end_session` still honours `post_logout_redirect_uri` afterwards. macOS auth lifecycle not yet validated |
| Auth0 | Configuration guide | Native-app PKCE is expected to work; API audience and refresh policy are provider settings |
| Microsoft Entra ID | Configuration guide | Use a tenant-specific v2 issuer and a public native-app registration. Advertises no `revocation_endpoint`, so logout is browser and local only |
| Other OIDC providers | Compatibility checklist | Expected when discovery, PKCE S256, public token exchange, nonce-bearing ID tokens, and matching redirects are supported |

Only Keycloak has completed a project-owned live-provider run so far. Automated
tests use `oidctest.FakeIDPServer`; they do not prove a provider's console
configuration or operational quirks. See the
[generic OIDC checklist](idp-setup-generic-oidc.md) for the actual contract.

## Design Decisions

| Decision | Rationale |
|----------|-----------|
| Core has zero framework dependencies | Usable with any Go application, not just Wails |
| Separate repos for core and wrapper | Independent versioning, clear dependency direction |
| Interfaces over concrete types | Testability, platform flexibility |
| No OS-specific deep-link bridge in core | `mobileflow.Handler` validates delivered callbacks; the application owns OS registration, the framework host owns native event production, and an adapter may forward surfaced URLs |
| In-memory default; optional filestore | Minimal clients need no filesystem; persistent apps can inject the CGo-free encrypted store |
| OS keyring deferred to a future backend | The TokenPersistence interface allows adding it later without breaking changes |
| Random persistent key (not hostname) | Hostname changes don't invalidate tokens |
| DeferredEventBus pattern | Solves Wails startup ordering (services created before app is ready) |
