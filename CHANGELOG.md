# Changelog

All notable changes to go-pkceflow are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [v0.10.0-beta.1] - 2026-12-08

A minor release: it adds API (`Config.RefreshRefusal`, `TokenState.NeedsLogin`
and `RefreshInFlight`, `AuthStatusResult.NeedsLogin`, `EventReauthRequired`,
`oidctest.CheckStoreRoundTrip`). Nothing is removed. A custom `TokenPersistence`
must now store every exported `TokenState` field; see Changed.

### Security
- Bumped `github.com/go-jose/go-jose/v4` from v4.1.4 to v4.1.9. This picks up
  the fixes for GHSA-mgcc-cww5-fp2q (denial of service when parsing a JWK Set
  that contains RSA keys), GHSA-vvm8-gf78-28g4 (panic in JSON parsing),
  GHSA-4w3g-jfj2-cw2q (panic in CBC-HMAC processing), and the advisories
  fixed in go-jose v4.1.7. go-pkceflow parses the provider's JWK Set on every
  key fetch, so the RSA-key fix applies to it directly. The Go floor is
  unchanged.

  Since go-jose v4.1.6, an RSA key with a modulus over 4096 bits is rejected.
  If a provider's JWK Set contains such a key and the key advertises a
  supported `alg` (or none), go-oidc fails to load the whole set. A login then
  fails, and a refresh is treated as a key-fetch failure: the rotated tokens
  and the previous ID token are kept. Common providers use 2048-bit keys, and
  4096-bit keys still work. An application that must accept larger keys can
  raise `jose.MaxRSAModulusBits` before the first key fetch.

### Fixed
- A refresh is now inconclusive whenever its request may have reached the
  provider and no OAuth error code came back, whether or not a caller was still
  waiting. Previously only an attempt that ran out of its deadline, or failed
  after every caller had stopped waiting, was marked. A response lost while a
  caller waited (a client timeout, a dropped connection, a gateway's 5xx page)
  went unmarked, so on a provider that rotates refresh tokens the next attempt
  presented the spent token, and its `invalid_grant` ended the session. That
  refusal now keeps grace and parks the generation. A refresh that never left
  the client (offline, a DNS failure, a refused connection, a failed TLS
  handshake, or a connection attempt cut short by the attempt's deadline) is no
  longer marked, even after every caller has left, so a later `invalid_grant`
  ends the session as it should. Whether the request may have been sent is
  read from `net/http/httptrace`, which is trusted only for net/http's own
  `Transport`. Any other transport passed with `WithHTTPClient`, including a
  wrapper around `http.Transport`, fails safe: its failures count as possibly
  sent unless they are dial or DNS errors (#112).
- A refresh interrupted by a restart is now inconclusive too. Before sending a
  refresh request, the Client saves the current state with the new
  `TokenState.RefreshInFlight` set; the next state it saves clears it.
  `RestoreSession` treats a restored state that is still marked as one whose
  refresh token may have been spent, so the provider's refusal of it keeps
  grace and parks the generation. Previously, an app killed mid-refresh, or one
  whose refreshed state could not be saved, presented the spent token after a
  restart, and the refusal ended the session. A session-integrity failure
  saves the state again without the marker, so a restart still ends that
  session. Any other failed refresh leaves the marker, which errs toward
  keeping the session after a restart. The marker is not saved when storage
  shows that another Client sharing it has moved on (a newer refresh token, or
  no refresh token although this Client's Save succeeded), so a live token or
  an ended session is never overwritten (#112).

### Added
- `Config.RefreshRefusal`, an opt-in policy for a refused refresh token
  (#104). The default, `RefusalEndsSession`, is unchanged. Under
  `RefusalKeepsGrace`, an `invalid_grant` refusal keeps the session usable
  until the grace period that was already running ends, and asks the user to
  sign in again: `AuthStatusResult.NeedsLogin`, persisted as
  `TokenState.NeedsLogin`, and the new `oidcauth:reauth-required` event
  (`EventReauthRequired`). The refused token is never presented again, the
  access token is returned while it is valid and not after, `Login` clears the
  state, and when grace runs out the refresh loop ends the session and emits
  `oidcauth:session-expired` once, after a restart too. A superseded refusal
  still parks; an inconclusive one also leads to `NeedsLogin`; a store that
  another `Client` emptied gets no needs-login session written back. With no
  grace left, a refusal is handled as by default. This keeps users
  of providers that end refresh tokens on a fixed schedule from being locked
  out every time a token runs out, at the cost of a revoked user also keeping
  access until grace ends.
- `TokenState.RefreshInFlight`, set only in persisted state; see above.
- `oidctest.CheckStoreRoundTrip`, which checks that a `TokenPersistence`
  implementation stores and returns every exported `TokenState` field. It finds
  the fields by reflection, so fields added later are checked too.

### Changed
- A refresh is not sent when the in-flight marker cannot be saved. The attempt
  fails like an unreachable provider, so grace is unaffected and the stored
  refresh token stays valid; previously the token was spent even though the
  rotated one could not be saved. This includes iOS Keychain items that cannot
  be written between a reboot and the first unlock.
- Each token generation's first refresh attempt now writes the store once more,
  before the request is sent. Once that write succeeds, later attempts for the
  same generation skip it; while it keeps failing, each attempt tries again.
- `TokenPersistence` now documents that implementations must store and return
  every exported `TokenState` field, including fields added in later versions.
  `filestore` and `oidctest.MemoryStore` already do. A custom store that maps
  fields one at a time must add `RefreshInFlight` and `NeedsLogin`.

## [v0.9.1-beta.1] - 2026-11-30

### Changed
- `ErrFlowCancelled` now carries the context cause that ended the flow, so
  callers can tell a login that ran out of time
  (`errors.Is(err, context.DeadlineExceeded)`) from one the caller cancelled
  (`errors.Is(err, context.Canceled)`). Previously every cause — the configured
  `LoginTimeout` elapsing, the caller's own deadline, an explicit cancellation,
  and supersession by a newer operation — returned an identical bare sentinel,
  so a consuming UI could not distinguish a timed-out sign-in from a deliberate
  cancellation. A superseded flow still reports no cause, since nothing timed out
  and nobody cancelled. `errors.Is(err, ErrFlowCancelled)` is unchanged and keeps
  matching in every case; only the message gains a suffix.
- `oidctest`: `WithRefreshTTL` is now enforced. It was stored but never read, so
  refresh tokens never expired in the fake IdP. The lifetime (still 24 hours by
  default) is measured from sign-in and kept across rotations, so a rotated
  refresh token keeps the session's absolute end, and a refresh past it fails
  with `invalid_grant`. Tests that run the fake on the real clock are unaffected.
  A test that advances a `WithClock` clock by more than the lifetime must pass a
  longer `WithRefreshTTL`, or `WithRefreshTTL(0)`, which now disables expiry.
- A token refresh that has started is no longer abandoned when its callers stop
  waiting. Previously, the last `AccessToken` caller cancelling, `StopRefreshLoop`
  (including `Pause` and mobile backgrounding), or a `StartRefreshLoop` that
  replaced a running loop cancelled the in-flight request. On a provider that
  rotates refresh tokens, a request the provider had already received spent the
  stored token without delivering its replacement. The next attempt presented
  the spent token, and after a restart that ended the session. The attempt now
  runs to completion under its own two-minute deadline and commits and persists
  what it receives. A later caller for the same token generation joins it rather
  than presenting the token again. As before, a refusal is treated as
  inconclusive when an earlier attempt failed after every caller had stopped
  waiting, unless the failure carried an OAuth error code; a dropped connection
  or a gateway's 5xx page counts, and so does running out of the deadline. An
  attempt for a token generation that has since been replaced, and that nobody
  waits for, is stopped rather than allowed to delay a refresh of the current
  generation.
- A refresh whose new ID token cannot be verified because the provider's
  signing keys could not be fetched no longer ends the session (#111). That
  covers a key endpoint that fails or cannot be reached, and a fetch cut short
  by the refresh attempt's own deadline. Keys are fetched on the first refresh
  after every start, because the key cache starts empty, and after the provider
  rotates its signing keys. Previously the failure counted as a
  session-integrity failure and the rotated access and refresh tokens were
  discarded; on a provider that rotates refresh tokens, the stored token was
  already spent, so the session also ended after a restart. Now the rotated
  tokens are committed and persisted, the new ID token is discarded unread, and
  the previously verified ID token and its claims are kept until a later refresh
  returns one that verifies. If the keys are fetched and the signature matches
  none of them, or a claim check fails, the session still ends, and so it does
  when the previous ID token is missing or names no subject.
- RP-Initiated Logout now sends `client_id` alongside `id_token_hint` (#102),
  as RP-Initiated Logout 1.0 allows. The hint is often no longer a live token
  when `Logout` runs: grace can reach logout after the ID token expired, a
  refused session keeps its ID token only so `Claims` can still name the user,
  and revocation runs first and ends the session the hint names. `client_id`
  gives the provider a way to validate `post_logout_redirect_uri` that does not
  depend on the hint. Validated against Keycloak 26.0.8 with the revocation
  smoke test, which now asserts the parameter is sent.
- `oidctest`: `end_session` rejects a `client_id` other than the configured
  client with 400, in strict and lenient mode, since RP-Initiated Logout 1.0
  requires the provider to check it against the client the hint was issued to.
  A request without `client_id` is still accepted.

### Fixed
- Session timing no longer drifts while the computer sleeps. Go timers, and
  comparisons between two in-process `time.Now` readings, use the monotonic
  clock, which on Linux and macOS stops during sleep. A laptop that slept through
  a scheduled background refresh ran it late by the time spent asleep; the same
  held for a pending persistence retry and for the `oidcauth:session-expired`
  event due at grace end after a refused client registration. Worse,
  `AccessToken` and `AuthStatus` could judge an access token valid, or a grace
  window open, after the wall clock had passed its end, because the expiry and
  the current time were both in-process readings compared on the stopped clock.
  The same stored state was judged correctly after a restart, since persisted
  times carry no monotonic reading. The library now strips monotonic readings
  from the instants it keeps in `TokenState` and from its own clock reads, so
  validity, grace and every loop deadline use wall-clock time, and the refresh
  and persistence supervisors re-read the wall clock at least every five
  minutes. Work that fell due during sleep now runs within five minutes of
  waking. Events are still delivered at most once and in the same order, and
  still deferred while the loop is stopped. Windows was largely unaffected: Go's
  monotonic clock there counts sleep, and the runtime wakes timers on resume.

### Added
- `oidctest.FakeIDPServer` can model more refresh-token providers (#104):
  - `WithSlidingRefreshExpiry` measures the refresh lifetime from the most recent
    refresh instead of from sign-in, as an idle timeout.
  - `WithoutRefreshRotation` and `SetRefreshRotation` model a provider that keeps
    one refresh token: the presented token stays valid and the response omits
    `refresh_token`.
  - `WithRefreshReuseDetection` revokes the live token of a family when a
    rotated-out token from it is presented again, and refuses both with
    `invalid_grant`, as Auth0, Okta, and Keycloak with "Revoke Refresh Token" do.
  - `GrantErrors.SetWithDescription` refuses one grant type with a chosen
    `error` and `error_description`, or none, persistently like `Set`.
    `QueueError` and `SetTokenError` hit every grant type, and `Set` always sent
    the same description.
  - `LoseNextRefreshResponse` processes the next refresh in full, so the token
    really rotates, then loses the response with `ResponseLossHang`,
    `ResponseLossReset` (TCP reset), or `ResponseLossBadGateway` (a 502 HTML
    page). It returns a channel that closes once the refresh has been processed.
- Skip-by-default live-provider smoke test for RFC 7009 revocation on logout
  (`TestKeycloakRevokesRefreshTokenOnLogout`, gated on `PKCEFLOW_SMOKE_ISSUER`).
  It covers the two things the fake IdP cannot: that a public client is accepted
  at `/revoke` with `client_id` alone, and that `end_session` still honours
  `post_logout_redirect_uri` after revocation. Validated against Keycloak 26.0.8.

## [v0.9.0-beta.11] - 2026-08-20

### Changed
- **Behaviour change:** the offline grace period no longer extends a session the
  provider has authoritatively refused. When a refresh fails with
  `invalid_grant` — the provider was reachable and rejected the refresh token as
  revoked or expired — the session now ends at once: `AccessToken` returns `""`,
  `AuthStatus` reports `GraceMode: false` and `CanUseApp: false`, and
  `oidcauth:session-expired` is emitted immediately instead of at
  `LastAuthAt + GracePeriod`. The refusal is persisted, so it also survives a
  restart; previously the block was in-memory only, so a revoked account regained
  a full grace window on every launch. Grace exists for "the app could not reach
  the provider", not for "the provider said no": before this change a
  deliberately revoked account kept working for the entire configured grace
  window, on a working network.

  Unchanged and still covered by grace: transport errors, timeouts, DNS
  failures, offline use, and any response that carries no OAuth error code
  (including 5xx and non-standard bodies) — classification is by error code, not
  by HTTP status. So are `invalid_client` / `unauthorized_client`, which refuse the client
  registration rather than the token, and a fresh `Login` would fail too, so
  ending grace there would strand the user. Also unchanged: a refusal is treated
  as inconclusive, and grace is kept, when an earlier refresh for the same
  generation was abandoned in flight (a cancelled request, `Pause`, or mobile
  backgrounding) or when stored state holds a demonstrably newer refresh token.
  Both indicate refresh-token rotation rather than revocation.

  The refused session keeps its ID token, so `Claims` still names the user a
  re-authentication prompt should address, and drops every credential and
  timestamp. Applications that relied on grace surviving revocation must treat
  `oidcauth:session-expired` and `AuthStatus().CanUseApp == false` as the
  authoritative signal to re-authenticate, and must not infer session state from
  resource-server status codes.
- `IsPermanentError` is unchanged in behaviour, but its documentation no longer
  claims a permanent error means the refresh token is invalid: only
  `invalid_grant` says that, and only that code ends grace.
- Refresh failures that permanently park a token generation, and
  session-integrity failures, are now logged at Warn rather than Debug on both
  the on-demand and background-loop paths, so a revocation leaves a trace under
  a default handler.
- Documentation: refreshed the stale pre-1.0 release gate status (#88) and
  aligned the logout callback examples with the CLI default (#89).

### Security
- ID token `azp` (authorized party) validation on both login and refresh, per
  OIDC Core 3.1.3.7. go-oidc only checks that the client ID appears in `aud`, so
  an ID token issued to a *different* client was previously accepted. A present
  `azp` must equal the configured client ID; an absent one is accepted for a
  single-audience token and rejected when the token carries more than one
  audience, where the spec requires it. A mismatch is logged at Warn with both
  client IDs so a provider misconfiguration is diagnosable in the field.

### Added
- `oidctest`: `SetForceAzp`, `SetForceAzpRawJSON`, and `SetForceAudiences` for
  adversarial authorized-party and multi-audience ID token testing.
- Best-effort RFC 7009 refresh-token revocation during `Logout`, when discovery
  advertises a `revocation_endpoint`. RP-Initiated Logout ends the browser
  session but does not necessarily invalidate an offline grant, and
  `offline_access` is requested by default, so previously a copy of the token
  store taken before logout could stay redeemable for the provider's whole
  offline-session window. The POST runs after the local commit and before the
  browser round trip, carries `token_type_hint=refresh_token` and the public
  `client_id`, is bounded by its own short timeout so it cannot starve the
  browser logout, and never follows redirects, so a discovery document cannot
  replay a refresh token to another host. Failures are logged without token or
  response-body text and never change what `Logout` returns. A logout superseded
  by a newer `Login` skips revocation, because session-bound refresh tokens make
  it possible to tear down the session that `Login` just established. Providers
  without RFC 7009 support, such as Microsoft Entra ID, are unaffected.
- `oidctest`: a `/revoke` endpoint that really invalidates the refresh token,
  `revocation_endpoint` in the discovery document,
  `Hooks.SetRevocationHook`, and `WithOmitRevocationEndpoint`.

## [v0.9.0-beta.10] - 2026-08-11

### Added
- `BearerTransport` for automatic access-token injection into an `http.Client`
  (#87).

### Changed
- `examples/cli`: `--logout-path` now defaults to `/logout-callback` instead of
  being empty (#86).
- Documentation: separated the desktop and mobile callback sections (#85).

## [v0.9.0-beta.9] - 2026-08-08

### Added
- `desktopflow`: `LogoutHTML` for a distinct logout callback page (#83).

### Changed
- Documentation: documented `LogoutHTML`, `SetLogoutPath`, and custom callback
  pages (#84).

## [v0.9.0-beta.8] - 2026-08-07

### Added
- `oidctest`: Strict native-client protocol enforcement (PKCE mandatory,
  redirect URI validation, code expiry, response_type and scope checks) (#77).
- `oidctest`: Adversarial ID token and JWKS testing (key rotation, forced
  issuer/audience/expiry, JWKS failure simulation) (#78).
- `oidctest`: Request/response scripting (per-endpoint hooks, request recorder,
  per-grant-type error injection) (#79).
- `oidctest`: `RecordingEmitter.WaitForEvent` for async test assertions (#80).
- `oidctest`: `FailingStore` for testing persistence error paths (#80).
- `CHANGELOG.md` (#81).

### Changed
- **Breaking:** `DefaultScopes` is now a function returning a fresh copy on each
  call, instead of a package-level variable. Callers that read or mutated the
  variable must call `DefaultScopes()` (#82).

### Fixed
- Fence canceled and stale `Init` generations so a superseded discovery call
  cannot commit its snapshot or emit `oidcauth:init-failed` (#76).

## [v0.9.0-beta.7] - 2026-07-29

### Fixed
- Surface session restore persistence errors through the public API so callers
  can distinguish "no session" from "storage broken" (#74).

### Changed
- Clarified mobile boundaries and release gates in documentation (#73).

## [v0.9.0-beta.6] - 2026-07-25

### Fixed
- Recover failed token persistence saves without dropping the in-memory session (#69).
- Order overlapping client auth operations (Login/Logout serialization) (#68).
- Recheck refresh grace window after token refresh completes (#66).

### Added
- Native OS CI matrix gates protected branch merges (#70).
- Package-aware coverage policy enforcement (#67).
- Filestore persistence invariant hardening (#65).

## [v0.9.0-beta.5] - 2026-07-20

### Fixed
- Implement DHCP-style refresh scheduling with 50%/25%/12.5% lifetime stages
  stopping at access-token expiry (#62).
- Serialize refresh grants and session commits to prevent concurrent refresh
  races (#61).

## [v0.9.0-beta.4] - 2026-07-15

### Fixed
- Harden mobile callback correlation and active-flow filtering (#59).
- Harden refresh and OAuth parameter handling (#56).

### Added
- OS matrix CI with govulncheck (#54).
- Provider guides: Auth0, Entra ID, generic OIDC (#57).

## [v0.9.0-beta.3] - 2026-07-11

### Fixed
- Force `AuthStyleInParams` for public PKCE clients, preventing Keycloak
  single-use code invalidation when the oauth2 library probes Basic auth (#51).

## [v0.9.0-beta.2] - 2026-07-08

### Added
- `filestore.DefaultDir` and `filestore.NewDefault` helpers for standard
  XDG/AppData token storage paths (#50).
- `WithHTTPClient` option to route all library HTTP through a custom client (#49).

## [v0.9.0-beta.1] - 2026-07-04

### Added
- Initial feature-complete pre-release.
- OIDC Authorization Code + PKCE S256 login and RP-Initiated Logout.
- Token refresh with background DHCP-style scheduling.
- Desktop flow handler (loopback callback server + system browser).
- Mobile flow handler (URI-correlated deep-link handler).
- Encrypted filestore (AES-256-GCM, machine-ID key derivation).
- Event bus utilities (DeferredEventBus, NoopEventBus).
- Test infrastructure: FakeIDPServer, MemoryStore, RecordingEmitter,
  FakeFlowHandler.
- ID token claims helper.
- Example CLI application.
- Documentation: architecture, how-it-works, IdP setup guides, mobile
  deep-linking guide.

[Unreleased]: https://github.com/GyldendalDigital/go-pkceflow/compare/v0.10.0-beta.1...HEAD
[v0.10.0-beta.1]: https://github.com/GyldendalDigital/go-pkceflow/compare/v0.9.1-beta.1...v0.10.0-beta.1
[v0.9.1-beta.1]: https://github.com/GyldendalDigital/go-pkceflow/compare/v0.9.0-beta.11...v0.9.1-beta.1
[v0.9.0-beta.11]: https://github.com/GyldendalDigital/go-pkceflow/compare/v0.9.0-beta.10...v0.9.0-beta.11
[v0.9.0-beta.10]: https://github.com/GyldendalDigital/go-pkceflow/compare/v0.9.0-beta.9...v0.9.0-beta.10
[v0.9.0-beta.9]: https://github.com/GyldendalDigital/go-pkceflow/compare/v0.9.0-beta.8...v0.9.0-beta.9
[v0.9.0-beta.8]: https://github.com/GyldendalDigital/go-pkceflow/compare/v0.9.0-beta.7...v0.9.0-beta.8
[v0.9.0-beta.7]: https://github.com/GyldendalDigital/go-pkceflow/compare/v0.9.0-beta.6...v0.9.0-beta.7
[v0.9.0-beta.6]: https://github.com/GyldendalDigital/go-pkceflow/compare/v0.9.0-beta.5...v0.9.0-beta.6
[v0.9.0-beta.5]: https://github.com/GyldendalDigital/go-pkceflow/compare/v0.9.0-beta.4...v0.9.0-beta.5
[v0.9.0-beta.4]: https://github.com/GyldendalDigital/go-pkceflow/compare/v0.9.0-beta.3...v0.9.0-beta.4
[v0.9.0-beta.3]: https://github.com/GyldendalDigital/go-pkceflow/compare/v0.9.0-beta.2...v0.9.0-beta.3
[v0.9.0-beta.2]: https://github.com/GyldendalDigital/go-pkceflow/compare/v0.9.0-beta.1...v0.9.0-beta.2
[v0.9.0-beta.1]: https://github.com/GyldendalDigital/go-pkceflow/releases/tag/v0.9.0-beta.1
