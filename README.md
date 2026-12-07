# go-pkceflow

A framework-agnostic Go library for OIDC Authorization Code flow with PKCE (RFC 7636, RFC 8252). Designed for native applications -- desktop, mobile, and CLI -- with pluggable token storage, event emission, and platform-specific auth flow handlers.

## Status

**Pre-1.0 beta.** The API may still change. A vanilla Keycloak run has covered
login, token exchange, refresh, and logout on both Linux and Windows. The
framework-agnostic mobile callback handler is tested, but each application or
framework adapter remains responsible for delivering the OS launch URL to it.
The macOS auth lifecycle still needs manual validation before a stable core
release. Mobile host validation is adapter-specific and does not gate core v1
or desktop dogfooding.

## Features

- OIDC discovery and PKCE S256 authorization code flow
- Desktop auth via localhost callback server and system browser
- Shared localhost callback broker (safe concurrency across independent clients)
- Deterministic per-client ordering for overlapping login and logout commands
- Framework-agnostic mobile callback handling for delivered Universal Links,
  App Links, and custom-scheme URLs
- RP-Initiated Logout with separate, correlated post-logout redirect URIs, plus
  best-effort RFC 7009 refresh-token revocation
- ID token claims decoding (`client.Claims()`)
- Encrypted token persistence (AES-256-GCM filestore, pluggable interface)
- Background token refresh with DHCP-style lifetime scheduling
- Offline grace period for intermittent connectivity
- Event-driven auth state notifications
- Custom HTTP client injection (`WithHTTPClient`) for proxies, custom CA/mTLS, and transport tuning
- Test infrastructure (`oidctest` package with FakeIDPServer) for testing without a real IdP
- No CGo -- cross-compiles from any platform

## Installation

```bash
go get github.com/GyldendalDigital/go-pkceflow
```

## Quick Start

```go
package main

import (
    "context"
    "fmt"
    "log"

    "github.com/GyldendalDigital/go-pkceflow"
    "github.com/GyldendalDigital/go-pkceflow/desktopflow"
    "github.com/GyldendalDigital/go-pkceflow/filestore"
)

func main() {
    ctx := context.Background()

    handler := desktopflow.New(15051)
    store, err := filestore.NewDefault("com.example.myapp")
    if err != nil {
        log.Fatal(err)
    }

    client, err := pkceflow.New(pkceflow.Config{
        IssuerURL: "https://your-idp.com/realms/your-realm",
        ClientID:  "your-client-id",
    }, handler, pkceflow.WithTokenPersistence(store))
    if err != nil {
        log.Fatal(err)
    }

    if _, err := client.RestoreSession(); err != nil {
        log.Fatal(err)
    }
    if err := client.Init(ctx); err != nil {
        if !client.AuthStatus().CanUseApp {
            log.Fatal(err)
        }
        log.Printf("OIDC discovery unavailable; using restored session: %v", err)
    }

    client.StartRefreshLoop(ctx)
    defer client.StopRefreshLoop()

    if !client.AuthStatus().CanUseApp {
        if err := client.Login(ctx); err != nil { // opens the system browser
            log.Fatal(err)
        }
    }

    token := client.AccessToken(ctx)
    status := client.AuthStatus()
    if status.GraceMode {
        fmt.Println("Restored offline session in grace mode; API token may be expired.")
        return
    }
    if !status.Valid || token == "" {
        log.Fatal("no valid access token")
    }
    fmt.Println("Authenticated; a valid access token is available to the Go backend.")
}
```

### Injecting Tokens into HTTP Clients

Use `BearerTransport` to automatically attach the access token to every
outgoing request:

```go
httpClient := &http.Client{
    Transport: pkceflow.BearerTransport(client.TokenFn(ctx), nil),
}
resp, err := httpClient.Get("https://api.example.com/protected")
```

The transport calls `TokenFn` on each request, refreshing the token if needed.
If no valid token is available, the request is sent without an Authorization
header. The original request is never mutated.

Register `http://127.0.0.1:15051/callback` as an allowed native-app redirect
URI at the provider. The provider guides below cover the other required
settings. Keep access and refresh tokens in the Go backend; do not display them
or send them to a webview.

### Login and Logout Callbacks (Desktop)

On desktop, the library opens a localhost server and shows an HTML page in the
browser when the IdP redirects back. To show the correct page for each flow,
configure a separate logout callback path and register it as a
`post_logout_redirect_uri` with the IdP:

```go
handler := desktopflow.New(15051)
if err := handler.SetLogoutPath("/logout-callback"); err != nil {
    log.Fatal(err)
}
// Register with the IdP:
//   redirect_uri:              http://127.0.0.1:15051/callback
//   post_logout_redirect_uri:  http://127.0.0.1:15051/logout-callback
```

With this setup, login shows "Authentication Successful" and logout shows
"Logged Out." Both paths share the same loopback port — only the path differs.

If `SetLogoutPath` is not called, the library falls back to the login path for
both flows and always shows "Authentication Successful." This works but is
confusing to end users.

### Login and Logout Callbacks (Mobile)

On mobile, callbacks arrive via deep links (Universal Links on iOS, App Links on
Android). The OS intercepts the redirect and delivers it directly to the app —
no browser page is rendered, so there is no HTML to customize. Use `SetLogoutURI`
to register a distinct deep link for logout:

```go
handler := mobileflow.New("https://myapp.example.com/auth/callback", openURL)
if err := handler.SetLogoutURI("https://myapp.example.com/auth/logout-callback"); err != nil {
    log.Fatal(err)
}
// Register with the IdP:
//   redirect_uri:              https://myapp.example.com/auth/callback
//   post_logout_redirect_uri:  https://myapp.example.com/auth/logout-callback
```

The separate URI is recommended so the app can distinguish which flow completed
and update its UI accordingly (e.g. show a "welcome back" screen vs. return to
the sign-in screen). Unlike desktop, there is no `LogoutHTML` field because the
user never sees a browser tab — the app resumes immediately.

### Custom Callback Pages (Desktop Only)

Override the default HTML pages shown in the browser after a callback:

```go
handler.SuccessHTML = "<html><body>You're signed in — close this tab.</body></html>"
handler.LogoutHTML  = "<html><body>Signed out — see you next time.</body></html>"
handler.ErrorHTML   = "<html><body>Something went wrong. Try again.</body></html>"
```

For production apps, use `//go:embed` to compile HTML files into the binary:

```go
import _ "embed"

//go:embed assets/success.html
var successPage string

//go:embed assets/logout.html
var logoutPage string

func setupHandler() *desktopflow.Handler {
    handler := desktopflow.New(15051)
    _ = handler.SetLogoutPath("/logout-callback")
    handler.SuccessHTML = successPage
    handler.LogoutHTML = logoutPage
    return handler
}
```

## Example CLI App

An interactive CLI demonstrating the full auth lifecycle is included:

```bash
go run ./examples/cli \
  --issuer=https://your-idp.com \
  --client-id=your-client-id \
  --port=15051
```

This opens a menu for login, logout, token inspection, and status display.
See [`examples/cli/main.go`](examples/cli/main.go) for the complete source.

The CLI configures a distinct post-logout redirect URI by default, so register
both of these with your IdP before trying logout:

```text
redirect_uri:              http://127.0.0.1:15051/callback
post_logout_redirect_uri:  http://127.0.0.1:15051/logout-callback
```

Pass `--logout-path` to choose a different path on the same host and port, or
`--logout-uri` to supply a full URI. The two flags are mutually exclusive.

## Configuration Notes

go-pkceflow targets public native clients. Do not configure or pass a
`client_secret`; native apps cannot keep one secret. Token requests put
`client_id` in the form body and never probe HTTP Basic authentication.

The default scopes are `openid profile email offline_access`. A provider may
require additional setup before it issues a refresh token, or a different
scope/authorization parameter entirely. Override `Config.Scopes` deliberately
when that is the case.

`Config.ExtraAuthParams` and `Config.ExtraTokenParams` are only for
provider-specific additions such as `prompt`, `audience`, or `resource`.
Protected OAuth/OIDC/PKCE parameters such as `nonce`, `state`, `scope`,
`redirect_uri`, `code_challenge`, `code_verifier`, `client_id`, and
`client_secret` are owned by the library and rejected during validation.
`ExtraTokenParams` applies to the initial authorization-code exchange, not
later refresh requests.

Use `WithHTTPClient` when discovery, JWKS, and token requests need a proxy,
custom CA bundle, mutual TLS, or transport tuning.

## Token Persistence Recovery

`RestoreSession` returns whether it installed a non-zero persisted state and an
error when the persistence backend could not be accessed. Missing or malformed
stored content is a normal logged-out result (`false, nil`). A restore error
does not change existing in-memory state, and its safe public message unwraps to
the backend cause for deliberate `errors.Is` or `errors.As` inspection. Token
validity and grace eligibility remain the responsibility of `AuthStatus`.

A verified refresh remains successful for the running process even if
`TokenPersistence.Save` reports an error. Rolling memory back is unsafe when a
provider has rotated and invalidated the previous refresh token. The Client
keeps the new generation authoritative, emits its auth event once, and marks
that exact generation for persistence recovery.

The same rule applies when Login commits successfully but its first Save fails.
While `StartRefreshLoop` is active, Save is retried independently after 1, 2,
4, and later seconds, capped at one minute. `StopRefreshLoop` pauses those
retries without forgetting them. A newer Login, refresh, or Logout supersedes
stale retry work under the same commit ordering used for normal persistence.

Until a Save returns nil, a restart may load the previous state, the new state,
or no readable state, depending on where the backend failed. A previous rotated
refresh token may be rejected after restart. Before sending a refresh request,
the Client saves the current state with `TokenState.RefreshInFlight` set, and
the refreshed state it saves next clears it. A restart that loads a state
still marked in flight therefore knows its refresh token may have been spent,
and a refusal of it keeps grace (see Grace Period Semantics). go-pkceflow also
checks whether the stored state holds a newer refresh token than the one that
was refused; if it does, the refusal is treated as a superseded generation and
grace continues. Otherwise the refusal is authoritative and the session ends.
The library never forces a browser login. Save-recovery errors are logged
without backend error text so a custom store cannot accidentally expose token
material.

If the in-flight marker cannot be saved, the refresh is not sent: the refreshed
state could not be saved either, and on a provider that rotates refresh tokens
sending would spend the only stored token. The attempt fails like an
unreachable provider, so grace is unaffected and the stored token stays valid.
On iOS this covers Keychain items that cannot be written between a reboot and
the first unlock. Once the marker is saved, later attempts for the same tokens
do not save it again, and neither does the first attempt after restoring a
state that is already marked, so repeated refresh attempts while offline do not
rewrite the store each time. While the store keeps refusing the marker, each
attempt tries again.

The marker is not saved when the store shows that another Client sharing it has
moved on: it holds a newer refresh token, or it holds no refresh token although
these tokens were saved successfully (another Client logged out or was
refused). The refresh is then sent unmarked, as before, so the store is not
overwritten.

A custom `TokenPersistence` must store and return every exported `TokenState`
field, including fields added in later versions. Serializing the whole struct,
as `filestore` does, keeps them all; a store that copies known fields one at a
time drops `RefreshInFlight` and `NeedsLogin`: a restart after an interrupted
refresh then looks like a clean session, and a needs-login session loses its
sign-in prompt. `oidctest.CheckStoreRoundTrip(store)` checks this
in a test.

After Logout, `RestoreSession` cannot reload tokens into that same Client even
if persistent deletion failed. A fresh process has no such in-memory tombstone,
so applications should treat a logged deletion failure as uncertain restart
durability while preserving Logout's existing best-effort return contract.

## Grace Period Semantics

`Config.GracePeriod` keeps the app usable when token refresh fails. It is
deliberately asymmetric, because "we could not ask the provider" and "we asked
and were refused" are different situations:

| Refresh outcome | Grace | `oidcauth:session-expired` |
|---|---|---|
| Transport error, DNS, timeout, offline | continues | not emitted |
| A response with no OAuth error code (including 5xx), or a code not listed below | continues | not emitted |
| `invalid_client`, `unauthorized_client` | continues | at grace end |
| `invalid_grant` | **ends immediately**, except in the two inconclusive cases below | immediately; at grace end when inconclusive |
| `invalid_grant` under `RefusalKeepsGrace` | continues on its existing clock, with `NeedsLogin` set | `oidcauth:reauth-required` immediately; `session-expired` at grace end |
| Session-integrity failure | **ends immediately**, in memory only | immediately |

The first two rows are retried until the access token expires. The supervisor
then parks that token generation without emitting anything, and `AuthStatus`
reports when grace runs out. Only an authoritative `invalid_grant` refusal's
event is delivered without a running refresh loop, because it is enqueued with
the state commit. The other events, including an inconclusive refusal's, are
delivered by the background supervisor, so they are deferred while that loop is
stopped or paused. `AuthStatus` is authoritative in all cases.

`invalid_grant` means the provider was reachable and refused the refresh token
itself: it is revoked or expired. Extending a session on that answer would let a
deliberately revoked account keep working for the whole grace window, so
go-pkceflow instead replaces the session with a refused one. That refused state
is persisted, so the refusal also survives a restart; it keeps the ID token, so
`Claims` still names the user for a re-authentication prompt, and drops every
credential, so nothing can be replayed.

`invalid_client` and `unauthorized_client` refuse the *client registration*
rather than the token. The user cannot resolve those, and a fresh `Login` would
fail at the authorization endpoint too, so grace continues to cover them. Note
the consequence: disabling a client registration at the provider is not a
session-revocation mechanism, since every installed app keeps working for up to
`GracePeriod`. Revoke refresh tokens or user sessions instead.

Two cases are deliberately treated as inconclusive rather than authoritative,
because a provider that rotates refresh tokens answers `invalid_grant` for a
merely superseded token:

- a refresh that never learned the provider's answer: its request may have
  reached the provider, and no OAuth error code came back. Once the request has
  been written, a client timeout, a dropped connection, a gateway's 5xx page and
  the attempt's two-minute deadline all count, whether or not a caller was still
  waiting. So does a refresh whose outcome was never saved before the app ended,
  for example because it was killed mid-refresh or the refreshed state could not
  be saved: the restored state is still marked in flight;
- a stored state holding a demonstrably newer refresh token.

Both keep grace. The token generation is parked as for `invalid_client`: it is
not refreshed again, and the supervisor emits `oidcauth:session-expired` at
grace end, or at once if grace has already run out.

A refresh that never left the client is not inconclusive. When no connection
could be made (offline, a DNS failure, a refused connection, a failed TLS
handshake, a connection attempt cut short by a timeout), the token was not
presented, so a later `invalid_grant` is authoritative. go-pkceflow tells the
two apart with `net/http/httptrace`, and trusts the trace only when the request
goes through net/http's own `Transport`, which is the default. With any other
transport passed with `WithHTTPClient`, including one that wraps
`http.Transport`, a failed request counts as possibly sent unless it failed with
a dial or DNS error. Behind such a transport, a connection attempt cut short by
a timeout therefore keeps grace for a later refusal.

A refresh that has been sent is not abandoned when its caller cancels, or when
the refresh loop is paused or stopped (including mobile backgrounding). The
request completes, and the rotated token it returns is committed and persisted.

The in-flight marker is cleared by saving the refreshed state, a refused
session, or a Login's state, and removed by Logout. Any other failed refresh
leaves it, including one that provably never left the client and one the
provider answered with an OAuth error code, so after a restart such a
generation's refusal keeps grace too. This errs toward keeping the session.

A session-integrity failure fails closed in memory and is not persisted, except
that the stored state is saved again without the in-flight marker: the provider
did answer. After a restart the stored state is evaluated again. On a provider
that rotates refresh tokens, the stored token was already spent before
verification failed, so the next refresh is refused and the session ends.

### Keeping grace after a refusal

Some providers end refresh tokens on a fixed schedule the app cannot
influence: a session that lasts a day from sign-in, whatever the app does. On
such a provider the default policy locks every online user out once a day,
while an offline user keeps grace because the refusal never arrives. An app
that would rather keep its users working can opt in:

```go
cfg := pkceflow.Config{
    // ...
    GracePeriod:    30 * 24 * time.Hour,
    RefreshRefusal: pkceflow.RefusalKeepsGrace,
}
```

Under `RefusalKeepsGrace`, an `invalid_grant` refusal no longer ends the
session while grace remains:

- The refused refresh token is dropped and never presented again.
- Grace continues on the clock that was already running, `LastAuthAt` plus
  `GracePeriod`. `AuthStatus` reports `Valid` while the access token is valid
  (until 30 seconds before it expires) and `GraceMode` after that, with
  `CanUseApp` true throughout.
- `AuthStatus().NeedsLogin` turns true, and `oidcauth:reauth-required` is
  emitted once, with the state commit. Use them to ask the user to sign in
  again while the app's content stays available. `NeedsLogin` is persisted
  (`TokenState.NeedsLogin`), so it survives a restart; the event does not
  repeat.
- `AccessToken` returns the access token while it is valid, and then `""`:
  an expired bearer token is no use to an API.
- A successful `Login` clears it. `Logout` behaves as usual.
- When grace runs out, the refresh loop replaces the session with a refused
  one, as the default policy does at the refusal, and emits
  `oidcauth:session-expired` once. This also happens after a restart, and does
  not need `Init`. `CanUseApp` and `NeedsLogin` turn false at grace end even
  while the loop is not running.

A refusal is still treated as superseded, and nothing is committed, when the
store holds a newer refresh token from another `Client`. When the store holds no
refresh token although this session was saved (another `Client` sharing it
logged out or recorded the refusal), the needs-login session is kept in memory
only, so a usable session is not written back. A refusal whose outcome was
inconclusive leads to `NeedsLogin` too: either way the token is dead. With no
grace left, or `GracePeriod` zero, a refusal is handled as it is by default.
`invalid_client` and `unauthorized_client` are unaffected.

The trade-off is deliberate: the provider's answer cannot tell an expired
refresh token from a revoked one, so a revoked user also keeps working until
grace ends. Opt in only when access to anything new is enforced on the server.
A custom `TokenPersistence` that drops `NeedsLogin` (see Token Persistence
Recovery) keeps grace after a restart but loses the prompt.

A refreshed ID token that cannot be verified because the provider's signing keys
could not be fetched is not a session-integrity failure. The refresh succeeds:
its access and refresh tokens are committed and persisted, the new ID token is
discarded unread, and the previous ID token and its claims are kept until a later
refresh returns one that verifies.

## Concurrent Login and Logout

Lifecycle ordering is scoped to one `Client`. The latest admitted `Login` or
`Logout` supersedes an older browser operation, except that overlapping Logout
calls coalesce. A superseded login returns `ErrFlowCancelled` and cannot persist
tokens or emit `oidcauth:logged-in`, even if its handler or HTTP transport
returns a late result. `ErrFlowCancelled` carries its context cause, so
`errors.Is(err, context.DeadlineExceeded)` identifies a flow that ran out of time
and `errors.Is(err, context.Canceled)` one the caller gave up on; a superseded
login reports neither. Logout clears local state and attempts persistent deletion
before its best-effort provider logout round trip.

Browser handler calls on one Client are handed off serially so a cancelled
mobile deep-link waiter can unregister before its replacement begins. Separate
Client instances remain independent and may use the desktop callback broker
concurrently. UI adapters may still reject overlapping commands as a user
experience guard; the Wails wrapper returns `flow_in_progress` for that case.

## Documentation

New to OAuth/OIDC or setting up an IdP for the first time? Start here:

| Guide | What it covers |
|-------|----------------|
| [How it works](docs/how-it-works.md) | Plain-language explanation of PKCE, the flow, tokens, and what the library does and does not solve |
| [Keycloak setup](docs/idp-setup-keycloak.md) | Run Keycloak locally and configure a public client, field by field |
| [Auth0 setup](docs/idp-setup-auth0.md) | Configure a hosted Native application, API audience, and refresh tokens |
| [Microsoft Entra ID setup](docs/idp-setup-entra.md) | Configure a native app registration, tenant issuer, redirects, and delegated scopes |
| [Generic OIDC setup](docs/idp-setup-generic-oidc.md) | Check any provider for discovery, public-client PKCE, refresh, and logout compatibility |
| [Mobile deep linking](docs/mobile-deep-linking.md) | Universal Links / App Links / custom schemes and wiring `DeliverURL` |
| [Architecture](docs/architecture.md) | Internal design, interfaces, token lifecycle |
| [Roadmap](docs/roadmap.md) | Completed milestones, remaining hardening, and release path |

## Packages

| Package | Purpose |
|---------|---------|
| `pkceflow` | Core Client API (New, Init, Login, Logout, AccessToken, TokenFn, BearerTransport) |
| `desktopflow` | Localhost callback server + system browser opener |
| `mobileflow` | URI- and state-correlated handler for mobile deep link callbacks |
| `filestore` | AES-256-GCM encrypted token persistence |
| `eventbus` | DeferredEventBus (startup ordering) and NoopEventBus |
| `oidctest` | FakeIDPServer and test doubles (MemoryStore, RecordingEmitter, FakeFlowHandler) |

## Related

- [wails-pkceflow](https://github.com/GyldendalDigital/wails-pkceflow) -- Wails v3 service wrapper for this library

## License

[MIT](LICENSE)
