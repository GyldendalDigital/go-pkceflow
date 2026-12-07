package pkceflow

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptrace"
	"sync/atomic"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

var errScheduledRefreshExpired = errors.New(
	"pkceflow: scheduled refresh reached access-token expiry",
)

// defaultRefreshAttemptTimeout bounds every refresh attempt, whether or not a
// caller still waits for it. It is generous on purpose: cutting a request short after
// the provider received it spends a rotating refresh token without delivering
// its replacement, so the bound exists only to stop a blackholed endpoint from
// holding the attempt open forever. An HTTPClient timeout, when configured,
// normally ends the request well before this.
const defaultRefreshAttemptTimeout = 2 * time.Minute

type refreshAttempt struct {
	revision     uint64
	snapshot     TokenState
	ctx          context.Context
	cancel       context.CancelFunc
	participants int
	done         chan struct{}
	complete     chan struct{}
	state        TokenState
	err          error

	// refusal is what commitCredentialRefusal knew when it decided a refusal
	// of this attempt's token; zero for any other failure.
	refusal refusalFacts
}

// refresh performs a single token refresh using the refresh token.
// Concurrent callers for one state revision share the same in-flight result.
// A later call may start a new attempt after a failed attempt has completed.
func (c *Client) refresh(ctx context.Context, snapshot *TokenState) (TokenState, error) {
	state, _, err := c.refreshAtRevision(ctx, snapshot, nil, 0)
	return state, err
}

// refreshForRevision prevents a timer that belonged to an older scheduler
// generation from starting a grant against newer state.
func (c *Client) refreshForRevision(
	ctx context.Context,
	snapshot *TokenState,
	revision uint64,
) (TokenState, bool, error) {
	return c.refreshAtRevision(ctx, snapshot, &revision, 0)
}

func (c *Client) refreshForSchedule(
	ctx context.Context,
	snapshot *TokenState,
	revision uint64,
	claimID uint64,
) (TokenState, bool, error) {
	return c.refreshAtRevision(ctx, snapshot, &revision, claimID)
}

func (c *Client) refreshAtRevision(
	ctx context.Context,
	snapshot *TokenState,
	expectedRevision *uint64,
	expectedClaimID uint64,
) (TokenState, bool, error) {
	attempt, leader, current, err := c.beginRefreshAttempt(
		ctx,
		snapshot,
		expectedRevision,
		expectedClaimID,
	)
	if err != nil || attempt == nil {
		return current, false, err
	}
	if leader {
		go c.runRefreshAttempt(attempt)
	}
	state, err := c.waitForRefreshAttempt(ctx, attempt)
	return state, true, err
}

func (c *Client) runRefreshAttempt(attempt *refreshAttempt) {
	state, shouldDrain, outcomeUnknown, refreshErr := c.performRefresh(
		attempt.ctx,
		&attempt.snapshot,
		attempt.revision,
	)

	// Commit before finishRefreshAttempt so no waiter can start a fresh attempt
	// against the refused generation, and outside performRefresh so the refusal
	// error survives: committing there would advance the revision and make
	// refreshFailure report the refusal as a success.
	if c.commitCredentialRefusal(attempt, refreshErr) {
		shouldDrain = true
	}
	if isSessionIntegrityError(refreshErr) {
		c.clearRefreshInFlight(attempt.revision)
	}
	c.finishRefreshAttempt(attempt, &state, refreshErr, outcomeUnknown)
	if shouldDrain {
		c.drainEvents()
	}
	close(attempt.complete)
}

// refreshDisposition is what one failed refresh means for the session.
type refreshDisposition uint8

const (
	// refreshRetry: the failure is temporary. Grace continues and the
	// generation is retried.
	refreshRetry refreshDisposition = iota

	// refreshRetryInconclusive: as refreshRetry, but the request may have
	// reached the provider and no answer came back, so a later refusal of this
	// generation may only mean this attempt spent the token.
	refreshRetryInconclusive

	// refreshPark: retrying cannot help, but nothing says the session is over.
	// Grace continues, the generation is not refreshed again, and the
	// supervisor emits EventSessionExpired when grace ends.
	refreshPark

	// refreshNeedsLogin: the refresh token is dead. Grace continues on its
	// existing clock, and the user is asked to sign in again.
	refreshNeedsLogin

	// refreshRevoked: the session ends now, and the end is persisted.
	refreshRevoked

	// refreshIntegrity: the response failed a session-integrity check. The
	// session fails closed at once, in memory.
	refreshIntegrity
)

// refusalFacts is what the Client knows, beyond the error itself, when the
// provider refuses a refresh token.
type refusalFacts struct {
	policy RefreshRefusalPolicy

	// inconclusive: an earlier attempt for this generation may have spent the
	// token without learning the provider's answer.
	inconclusive bool

	// superseded: the store holds a newer refresh token, saved by another
	// Client sharing it.
	superseded bool

	// graceRemains: the generation's grace period has not run out.
	graceRemains bool
}

// refreshFailureDisposition decides what a failed refresh means for the
// session: finishRefreshAttempt applies its result to the generation, and
// commitCredentialRefusal commits a refusal's (credentialRefusalDisposition is
// its refusal rows). AccessToken and the refresh loop only ask whether to stop
// retrying, which IsPermanentError answers; a new row must keep the two in
// step. refusal is called only for a refused refresh token, to learn what else
// the Client knows.
func refreshFailureDisposition(
	err error,
	outcomeUnknown bool,
	refusal func() refusalFacts,
) refreshDisposition {
	switch {
	case isSessionIntegrityError(err):
		return refreshIntegrity
	case isCredentialRefusedError(err):
		return credentialRefusalDisposition(refusal())
	case IsPermanentError(err):
		// A refused client registration: the user cannot resolve it, and a
		// fresh Login would fail too.
		return refreshPark
	case outcomeUnknown:
		return refreshRetryInconclusive
	default:
		return refreshRetry
	}
}

// credentialRefusalDisposition decides what a refused refresh token means.
// A superseded generation comes first under both policies: the refusal
// concerns a token another Client already replaced, and nothing may be written
// over its newer state.
func credentialRefusalDisposition(facts refusalFacts) refreshDisposition {
	switch {
	case facts.superseded:
		return refreshPark
	case facts.policy == RefusalKeepsGrace && facts.graceRemains:
		// An inconclusive refusal also lands here: whether this Client spent
		// the token or the provider ended it, the token is dead and only a
		// sign-in can replace it. With no grace left there is nothing to keep,
		// and the rows below decide as they do by default.
		return refreshNeedsLogin
	case facts.inconclusive:
		// On a rotating provider this refusal may mean an earlier attempt
		// spent the token, not that the session was revoked.
		return refreshPark
	default:
		return refreshRevoked
	}
}

// commitCredentialRefusal decides what the provider's refusal of the refresh
// token means and commits it, and reports whether the caller must drain
// events. It records the facts it decided on in attempt.refusal, for
// finishRefreshAttempt.
//
// RefusalEndsSession installs a refused generation. It keeps the ID token, so
// Claims still names the user a re-authentication prompt should address, and
// drops every credential and timestamp, which is what withdraws grace:
// AccessToken finds no refresh token and no grace anchor, AuthStatus reports
// the session unusable, and the refresh loop parks.
//
// RefusalKeepsGrace installs a needs-login generation instead: the refresh
// token is dropped, and everything grace depends on is kept.
//
// Persisting either is the point: the in-memory permanent block is keyed to a
// state revision and does not survive a restart, so without a durable mark a
// revoked account regained a fresh grace window on every launch, and a
// needs-login session lost its prompt.
//
// Commit before finishRefreshAttempt so no waiter can start a fresh attempt
// against the refused generation.
func (c *Client) commitCredentialRefusal(
	attempt *refreshAttempt,
	refreshErr error,
) bool {
	if !isCredentialRefusedError(refreshErr) {
		return false
	}
	attempt.refusal = refusalFacts{policy: c.config.RefreshRefusal}

	c.stateCommitMu.Lock()
	c.mu.Lock()
	if c.stateRevision != attempt.revision {
		// A newer generation already replaced the refused one.
		c.mu.Unlock()
		c.stateCommitMu.Unlock()
		return false
	}
	facts := refusalFacts{
		policy:       c.config.RefreshRefusal,
		inconclusive: c.refreshInconclusiveLocked(attempt.revision),
		graceRemains: c.graceRemains(&attempt.snapshot, c.now()),
	}
	saveFailed := c.persistenceRetry.valid &&
		c.persistenceRetry.revision == attempt.revision
	c.mu.Unlock()

	// Persistence runs under stateCommitMu but never mu. A Load failure is not
	// evidence that another Client moved on.
	persisted, loadErr := c.store.Load()
	facts.superseded = loadErr == nil &&
		supersededRefreshToken(&persisted, &attempt.snapshot)
	// The store holds no refresh token although this generation was saved:
	// another Client sharing it logged out, or recorded this refusal itself.
	// A needs-login generation is then held in memory only, so a usable
	// session is not written back over it.
	storeCleared := loadErr == nil && persisted.RefreshToken == "" && !saveFailed
	attempt.refusal = facts
	disposition := credentialRefusalDisposition(facts)

	var next TokenState
	var event string
	switch disposition {
	case refreshNeedsLogin:
		next = TokenState{
			AccessToken: attempt.snapshot.AccessToken,
			IDToken:     attempt.snapshot.IDToken,
			ExpiresAt:   attempt.snapshot.ExpiresAt,
			LastAuthAt:  attempt.snapshot.LastAuthAt,
			NeedsLogin:  true,
		}
		event = EventReauthRequired
	case refreshRevoked:
		next = TokenState{IDToken: attempt.snapshot.IDToken}
		event = EventSessionExpired
	default:
		c.stateCommitMu.Unlock()
		// Logged after unlocking: a consumer-supplied handler must not be able
		// to block state commits.
		switch {
		case facts.superseded:
			c.logger.Warn(
				"treating refresh refusal as superseded; persisted state holds a " +
					"newer refresh token",
			)
		default:
			c.logger.Warn(
				"treating refresh refusal as inconclusive; an earlier attempt for " +
					"this token generation never learned the provider's answer",
			)
		}
		return false
	}

	c.mu.Lock()
	if c.stateRevision != attempt.revision {
		c.mu.Unlock()
		c.stateCommitMu.Unlock()
		return false
	}
	c.advanceStateLocked(&next)
	committedRevision := c.stateRevision
	c.mu.Unlock()

	inMemoryOnly := disposition == refreshNeedsLogin && storeCleared
	var persistErr error
	if !inMemoryOnly {
		persistErr = c.store.Save(next)
		c.recordPersistenceSaveResult(committedRevision, persistErr, c.now())
	}
	shouldDrain := c.enqueueEvent(event, nil)
	c.stateCommitMu.Unlock()

	if loadErr != nil {
		c.logger.Warn("could not read persisted state while recording a refused refresh token")
	}
	if disposition == refreshNeedsLogin {
		c.logger.Warn(
			"provider refused the refresh token; keeping the session until " +
				"grace ends and asking for sign-in",
		)
	}
	if inMemoryOnly {
		c.logger.Warn(
			"persisted state no longer holds this session; keeping the " +
				"needs-login state in memory only",
		)
	}
	if persistErr != nil {
		c.logPersistenceSaveFailure()
	}
	return shouldDrain
}

// supersededRefreshToken reports whether persisted state demonstrably holds a
// newer refresh token than the one that was refused.
//
// Requiring a later LastAuthAt, not merely a different token, keeps the check
// from firing when the store is *behind* memory after a failed Save: there the
// persisted token is older, and suppressing the refusal would let a genuine
// revocation keep its grace window.
func supersededRefreshToken(persisted, attempted *TokenState) bool {
	return persisted.RefreshToken != "" &&
		persisted.RefreshToken != attempted.RefreshToken &&
		persisted.LastAuthAt.After(attempted.LastAuthAt)
}

func (c *Client) beginRefreshAttempt(
	ctx context.Context,
	snapshot *TokenState,
	expectedRevision *uint64,
	expectedClaimID uint64,
) (*refreshAttempt, bool, TokenState, error) {
	if err := ctx.Err(); err != nil {
		return nil, false, TokenState{}, err
	}

	for {
		c.refreshMu.Lock()
		c.mu.Lock()
		if expectedRevision != nil && c.stateRevision != *expectedRevision {
			current := c.state
			c.mu.Unlock()
			c.refreshMu.Unlock()
			return nil, false, current, nil
		}
		if c.state != *snapshot {
			current := c.state
			c.mu.Unlock()
			c.refreshMu.Unlock()
			return nil, false, current, nil
		}
		revision := c.stateRevision
		if c.refreshIntegrityBlockedLocked() {
			current := c.state
			c.mu.Unlock()
			c.refreshMu.Unlock()
			return nil, false, current, newSessionIntegrityError(
				"token generation is blocked after an integrity failure",
				nil,
			)
		}
		if c.refreshPermanentlyBlockedLocked() {
			current := c.state
			c.mu.Unlock()
			c.refreshMu.Unlock()
			return nil, false, current, errRefreshPermanentlyBlocked
		}
		if expectedClaimID != 0 {
			schedule := c.refreshSchedule
			if !schedule.valid ||
				schedule.revision != revision ||
				schedule.claimID != expectedClaimID ||
				schedule.disposition != refreshLoopActive {
				current := c.state
				c.mu.Unlock()
				c.refreshMu.Unlock()
				return nil, false, current, nil
			}
			if !c.now().Before(snapshot.ExpiresAt) {
				current := c.state
				c.mu.Unlock()
				c.refreshMu.Unlock()
				return nil, false, current, errScheduledRefreshExpired
			}
		}
		if c.oauth2 == nil || c.verifier == nil {
			c.mu.Unlock()
			c.refreshMu.Unlock()
			return nil, false, TokenState{}, ErrNotInitialized
		}
		active := c.refreshAttempt
		if active == nil {
			// Detached from the caller and bounded by its own deadline: once a
			// refresh token is presented, a rotating provider may already have
			// spent it, so the attempt must be allowed to learn the outcome even
			// after every caller has stopped waiting.
			attemptCtx, cancel := context.WithTimeout(
				context.WithoutCancel(ctx),
				c.refreshAttemptDeadline(),
			)
			attempt := &refreshAttempt{
				revision:     revision,
				snapshot:     *snapshot,
				ctx:          attemptCtx,
				cancel:       cancel,
				participants: 1,
				done:         make(chan struct{}),
				complete:     make(chan struct{}),
			}
			c.refreshAttempt = attempt
			c.mu.Unlock()
			c.refreshMu.Unlock()
			return attempt, true, TokenState{}, nil
		}
		sameRevision := active.revision == revision
		c.mu.Unlock()

		// An attempt keeps running after its last participant leaves, so a
		// later caller for the same generation joins it rather than presenting
		// the same refresh token a second time.
		if sameRevision {
			active.participants++
			c.refreshMu.Unlock()
			return active, false, TokenState{}, nil
		}
		if active.participants == 0 {
			// Nobody waits for this attempt and its generation has been
			// replaced, so whatever it learns can never be committed. Stop it
			// rather than make the current generation queue behind it.
			active.cancel()
		}
		c.refreshMu.Unlock()
		select {
		case <-active.done:
		case <-ctx.Done():
			return nil, false, TokenState{}, ctx.Err()
		}
	}
}

func (c *Client) waitForRefreshAttempt(
	ctx context.Context,
	attempt *refreshAttempt,
) (TokenState, error) {
	select {
	case <-attempt.complete:
		c.releaseRefreshParticipant(attempt)
		if attempt.err != nil {
			return attempt.state, attempt.err
		}
		c.mu.Lock()
		current := c.state
		c.mu.Unlock()
		return current, nil
	case <-ctx.Done():
		c.releaseRefreshParticipant(attempt)
		return TokenState{}, ctx.Err()
	}
}

// releaseRefreshParticipant records that a caller stopped waiting. It never
// cancels the attempt: by the time a caller can leave, the refresh token may
// already be on the wire, and a provider that rotates refresh tokens spends it
// on receipt. Abandoning the request then would discard the only copy of its
// replacement. The attempt finishes, or runs out of its own deadline, and
// commits whatever it learned.
func (c *Client) releaseRefreshParticipant(attempt *refreshAttempt) {
	c.refreshMu.Lock()
	attempt.participants--
	c.refreshMu.Unlock()
}

// refreshAttemptDeadline bounds one refresh attempt, including verifying the
// refreshed ID token, independently of any caller.
func (c *Client) refreshAttemptDeadline() time.Duration {
	if c.refreshAttemptTimeout > 0 {
		return c.refreshAttemptTimeout
	}
	return defaultRefreshAttemptTimeout
}

// finishRefreshAttempt publishes the attempt's result and records what its
// failure means for the generation. outcomeUnknown reports that the refresh
// request may have reached the provider and no OAuth error code came back.
//
// A refusal that commitCredentialRefusal turned into a refused or needs-login
// generation already replaced this one, so blocking it changes nothing.
func (c *Client) finishRefreshAttempt(
	attempt *refreshAttempt,
	state *TokenState,
	err error,
	outcomeUnknown bool,
) {
	c.refreshMu.Lock()
	if err != nil {
		disposition := refreshFailureDisposition(err, outcomeUnknown, func() refusalFacts {
			return attempt.refusal
		})
		c.mu.Lock()
		switch disposition {
		case refreshIntegrity:
			c.blockRefreshIntegrityLocked(attempt.revision, c.now())
		case refreshPark, refreshNeedsLogin, refreshRevoked:
			c.blockRefreshPermanentLocked(
				attempt.revision,
				&attempt.snapshot,
				c.now(),
			)
		case refreshRetryInconclusive:
			// The refresh token may have reached the provider, and no answer
			// came back. A provider that rotates refresh tokens may have spent
			// it, so a later refusal of this generation proves nothing. This
			// holds whether or not a caller was still waiting: a client
			// timeout, a dropped connection, a socket the OS reclaimed from a
			// backgrounded app, and a gateway's 502 all lose the answer alike.
			c.markRefreshInconclusiveLocked(attempt.revision)
		}
		c.mu.Unlock()
	}
	attempt.state = *state
	attempt.err = err
	if c.refreshAttempt == attempt {
		c.refreshAttempt = nil
	}
	attempt.cancel()
	close(attempt.done)
	c.refreshMu.Unlock()
}

// performRefresh runs one refresh_token grant and commits its result. Besides
// the refreshed state and the error, it reports whether the caller must drain
// events, and whether the outcome is unknown: the request may have reached the
// provider, and no OAuth error code came back.
func (c *Client) performRefresh(
	ctx context.Context,
	snapshot *TokenState,
	revision uint64,
) (refreshed TokenState, shouldDrain, outcomeUnknown bool, err error) {
	c.mu.Lock()
	if c.oauth2 == nil {
		c.mu.Unlock()
		return TokenState{}, false, false, ErrNotInitialized
	}
	oauthCfg := *c.oauth2
	verifier := c.verifier
	if verifier == nil {
		c.mu.Unlock()
		return TokenState{}, false, false, ErrNotInitialized
	}
	c.mu.Unlock()

	// Record on disk that this generation's refresh token is about to be sent,
	// so a restart before the outcome is saved knows the token may be spent.
	if current, superseded, err := c.saveRefreshInFlight(revision); superseded {
		return current, false, false, nil
	} else if err != nil {
		// Nothing was sent, so the token is still good. The outcome could not
		// have been saved either: on a provider that rotates refresh tokens,
		// sending now could spend the only stored token.
		state, refreshErr := c.refreshFailure(revision, err)
		return state, false, false, refreshErr
	}

	// Route the refresh through the configured HTTP client, if any.
	ctx = c.httpContext(ctx)

	// Use oauth2.TokenSource to perform the refresh. oauth2 sends the request
	// with this context, so the probe sees how far it got.
	oldToken := &oauth2.Token{
		RefreshToken: snapshot.RefreshToken,
	}
	tokenCtx, send := withRequestSendProbe(ctx)
	src := oauthCfg.TokenSource(tokenCtx, oldToken)

	newToken, err := src.Token()
	if err != nil {
		authErr := asAuthError(err)
		outcomeUnknown = send.mayHaveBeenSent(err) && !providerAnswered(authErr)
		state, refreshErr := c.refreshFailure(
			revision,
			fmt.Errorf("pkceflow: token refresh failed: %w", authErr),
		)
		return state, false, outcomeUnknown, refreshErr
	}

	// Preserve new refresh token; fall back to old if absent
	// (some IdPs rotate refresh tokens, others reuse the same one)
	refreshToken := newToken.RefreshToken
	if refreshToken == "" {
		refreshToken = snapshot.RefreshToken
	}

	// Extract ID token if present in extras
	idToken, _ := newToken.Extra("id_token").(string)
	if idToken == "" {
		idToken = snapshot.IDToken
	} else {
		idToken, err = c.refreshedIDToken(ctx, verifier, snapshot, idToken)
		if err != nil {
			state, refreshErr := c.refreshFailure(revision, err)
			return state, false, false, refreshErr
		}
	}

	// oauth2 derives Expiry from time.Now, so strip its monotonic reading as
	// Client.now does for LastAuthAt.
	now := c.now()
	newState := TokenState{
		AccessToken:  newToken.AccessToken,
		RefreshToken: refreshToken,
		IDToken:      idToken,
		ExpiresAt:    newToken.Expiry.Round(0),
		LastAuthAt:   now,
	}

	c.stateCommitMu.Lock()
	c.mu.Lock()
	if c.stateRevision != revision {
		current := c.state
		c.mu.Unlock()
		c.stateCommitMu.Unlock()
		return current, false, false, nil
	}
	c.advanceStateLocked(&newState)
	committedRevision := c.stateRevision
	c.mu.Unlock()
	persistErr := c.store.Save(newState)
	c.recordPersistenceSaveResult(committedRevision, persistErr, c.now())
	shouldDrain = c.enqueueEvent(EventTokenRefreshed, nil)
	c.stateCommitMu.Unlock()

	if persistErr != nil {
		c.logPersistenceSaveFailure()
	}
	return newState, shouldDrain, false, nil
}

// saveRefreshInFlight persists the generation at revision with RefreshInFlight
// set, before its refresh token is sent. It reports the current state and true
// when a newer generation has replaced this one, and an error when the marker
// could not be saved.
//
// The marker is saved once per generation. AccessToken tries a refresh on
// every call while the access token has expired, so without that an offline
// app in grace would write its store on every call.
func (c *Client) saveRefreshInFlight(revision uint64) (TokenState, bool, error) {
	// Every state commit holds stateCommitMu, so the generation cannot change
	// while the marker is saved, and a newer generation is never overwritten.
	c.stateCommitMu.Lock()
	c.mu.Lock()
	if c.stateRevision != revision {
		current := c.state
		c.mu.Unlock()
		c.stateCommitMu.Unlock()
		return current, true, nil
	}
	if c.refreshScheduleLocked(revision).inFlightSaved {
		c.mu.Unlock()
		c.stateCommitMu.Unlock()
		return TokenState{}, false, nil
	}
	marked := c.state
	saveFailed := c.persistenceRetry.valid && c.persistenceRetry.revision == revision
	c.mu.Unlock()

	// The marker belongs over this generation, or over the older one a failed
	// Save left behind. Leave the store alone, and send unmarked as before,
	// when another Client sharing it has moved on:
	//   - it rotated this token and saved the replacement; overwriting that
	//     would destroy a live refresh token, and if the provider refuses this
	//     one, commitCredentialRefusal recognizes it as superseded;
	//   - it logged out or saved a refused session, so the store holds no
	//     refresh token although this generation's own Save succeeded; writing
	//     the generation back would restore a session the user ended.
	// A Load failure is no evidence of either, so the marker is saved.
	if persisted, err := c.store.Load(); err == nil &&
		(supersededRefreshToken(&persisted, &marked) ||
			persisted.RefreshToken == "" && !saveFailed) {
		c.stateCommitMu.Unlock()
		return TokenState{}, false, nil
	}

	marked.RefreshInFlight = true
	saveErr := c.store.Save(marked)
	if saveErr == nil {
		c.mu.Lock()
		c.refreshScheduleLocked(revision).inFlightSaved = true
		if c.persistenceRetry.valid && c.persistenceRetry.revision == revision {
			// The store now holds this generation. A pending retry would save it
			// again without the marker and erase it while the request is out.
			c.persistenceRetry = persistenceRetryState{}
			c.signalRefreshLoopLocked()
		}
		c.mu.Unlock()
	}
	c.stateCommitMu.Unlock()

	if saveErr != nil {
		// Logged after unlocking: a consumer-supplied handler must not be able
		// to block state commits.
		c.logger.Warn("could not save token state before a refresh; refresh not sent")
		return TokenState{}, false, &refreshInFlightSaveError{cause: saveErr}
	}
	return TokenState{}, false, nil
}

// clearRefreshInFlight saves the generation at revision again without the
// in-flight marker, if this Client saved or restored it marked. It runs after a
// session-integrity failure: the provider answered, so the outcome is known,
// and the session fails closed. Left marked, a restart would treat the
// provider's refusal of the token that answer spent as inconclusive, and keep
// grace for a session that already failed closed.
func (c *Client) clearRefreshInFlight(revision uint64) {
	c.stateCommitMu.Lock()
	c.mu.Lock()
	if c.stateRevision != revision || !c.refreshScheduleLocked(revision).inFlightSaved {
		c.mu.Unlock()
		c.stateCommitMu.Unlock()
		return
	}
	unmarked := c.state
	c.mu.Unlock()

	// Rewrite the store only while it still holds this generation marked.
	// Anything else was written by another Client sharing it after the marker
	// was saved: a newer generation, which this Save would destroy; no session,
	// which it would restore; or this generation already saved unmarked. As
	// for saving the marker, a Load failure is no evidence of any of these,
	// so the Save goes ahead.
	if persisted, err := c.store.Load(); err == nil &&
		(!persisted.RefreshInFlight || !sameGeneration(&persisted, &unmarked)) {
		c.mu.Lock()
		c.refreshScheduleLocked(revision).inFlightSaved = false
		c.mu.Unlock()
		c.stateCommitMu.Unlock()
		return
	}

	saveErr := c.store.Save(unmarked)
	if saveErr == nil {
		c.mu.Lock()
		c.refreshScheduleLocked(revision).inFlightSaved = false
		c.mu.Unlock()
	}
	// A failed Save leaves the marker on disk. The persistence retry saves the
	// generation again from memory, which never carries the marker.
	c.recordPersistenceSaveResult(revision, saveErr, c.now())
	c.stateCommitMu.Unlock()

	if saveErr != nil {
		c.logPersistenceSaveFailure()
	}
}

// sameGeneration reports whether persisted state holds the generation held in
// memory: the same refresh token, authenticated at the same instant.
func sameGeneration(persisted, held *TokenState) bool {
	return persisted.RefreshToken == held.RefreshToken &&
		persisted.LastAuthAt.Equal(held.LastAuthAt)
}

// refreshInFlightSaveError reports a refresh that was not sent because the
// in-flight marker could not be saved. Like restoreSessionError, it keeps the
// store's error text out of logs and unwraps to it.
type refreshInFlightSaveError struct {
	cause error
}

func (e *refreshInFlightSaveError) Error() string {
	return "pkceflow: refresh not sent: could not save token state"
}

func (e *refreshInFlightSaveError) Unwrap() error {
	return e.cause
}

// requestSendProbe records, through net/http/httptrace, how far one token
// request got. The hooks may fire after the request has returned, so the flags
// are atomic.
type requestSendProbe struct {
	// trustTrace records that the request goes through net/http's own
	// Transport, which fires GetConn for every request and WroteHeaders before
	// writing the body, over HTTP/1.1 and HTTP/2 alike. Only then does a
	// missing WroteHeaders prove that nothing was written.
	trustTrace bool
	// connRequested records that the transport asked for a connection.
	connRequested atomic.Bool
	// wroteHeaders records that the request headers were written. The body,
	// which carries the refresh token, is written after them.
	wroteHeaders atomic.Bool
}

// withRequestSendProbe attaches a probe to ctx, which must already carry the
// HTTP client oauth2 will send the request with, if any.
func withRequestSendProbe(ctx context.Context) (context.Context, *requestSendProbe) {
	probe := &requestSendProbe{trustTrace: transportReportsWrites(ctx)}
	// WithClientTrace composes with a trace already on ctx, so a consumer's
	// own hooks keep firing.
	return httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
		GetConn:      func(string) { probe.connRequested.Store(true) },
		WroteHeaders: func() { probe.wroteHeaders.Store(true) },
	}), probe
}

// mayHaveBeenSent reports whether a token request that failed with err may
// have reached the provider. It defaults to yes. A request counts as never sent
// only when nothing was written and either net/http's Transport asked for a
// connection, so the trace is complete, or err is a dial or DNS failure.
//
// The trace covers what the error type cannot: a connection attempt cut short
// by a deadline fails with a bare context error, and a failed TLS handshake is
// not a dial error, yet in both nothing was written. Any other RoundTripper,
// including one that wraps net/http's, may fire some hooks and not others, or
// send the request on a context without the trace, so it gets the error type
// alone and fails safe.
func (p *requestSendProbe) mayHaveBeenSent(err error) bool {
	if p.wroteHeaders.Load() {
		return true
	}
	if p.trustTrace && p.connRequested.Load() {
		return false
	}
	return !isDialFailure(err)
}

// transportReportsWrites reports whether oauth2 will send a request made with
// ctx through net/http's own Transport, choosing the client as oauth2 does, and
// whether that Transport speaks only HTTP/1.1 and HTTP/2. HTTP/3 is excluded:
// in Go 1.27 net/http hands an HTTP/3 request to a connection that does not
// fire WroteHeaders.
func transportReportsWrites(ctx context.Context) bool {
	client, _ := ctx.Value(oauth2.HTTPClient).(*http.Client)
	if client == nil {
		client = http.DefaultClient
	}
	roundTripper := client.Transport
	if roundTripper == nil {
		roundTripper = http.DefaultTransport
	}
	transport, ok := roundTripper.(*http.Transport)
	if !ok {
		return false
	}
	return transport.Protocols == nil || onlyKnownProtocols(*transport.Protocols)
}

// onlyKnownProtocols reports whether p enables nothing beyond HTTP/1.1 and
// HTTP/2. Go has no exported accessor for HTTP/3, so p is rebuilt from the
// exported ones: any other protocol, HTTP/3 included, makes the copy differ.
func onlyKnownProtocols(p http.Protocols) bool {
	var known http.Protocols
	known.SetHTTP1(p.HTTP1())
	known.SetHTTP2(p.HTTP2())
	known.SetUnencryptedHTTP2(p.UnencryptedHTTP2())
	return known == p
}

// isDialFailure reports whether err shows that no connection to the provider
// was made.
func isDialFailure(err error) bool {
	var opErr *net.OpError
	if errors.As(err, &opErr) && opErr.Op == "dial" {
		return true
	}
	var dnsErr *net.DNSError
	return errors.As(err, &dnsErr)
}

// refreshedIDToken verifies the ID token a refresh returned and reports the ID
// token the refreshed state should carry. Every error it returns is a
// session-integrity failure.
//
// When the provider's signing keys cannot be fetched, the refreshed ID token
// cannot be checked, but nothing was found wrong with it either. It is then
// discarded unread and the previously verified ID token is kept, so the rotated
// access and refresh tokens can still be committed. Those are authenticated by
// TLS to the token endpoint, not by the ID token, as they are when a provider
// omits id_token, and claims are never taken from a token that was not
// verified. The next refresh verifies its ID token normally. This covers the
// attempt's deadline, or a newer generation, ending the fetch: as on the first
// refresh after a restart, when the key cache is empty, the fetch may simply
// not finish in time. It also covers a signature that fails against a cached
// key, since go-oidc then fetches the keys again before deciding.
//
// If keys are fetched and the signature matches none of them, or a claim check
// fails, the session still ends. So does a key-fetch failure when the previous
// ID token is missing or does not name a subject, the same checks a verified
// refresh applies to it.
func (c *Client) refreshedIDToken(
	ctx context.Context,
	verifier *oidc.IDTokenVerifier,
	snapshot *TokenState,
	raw string,
) (string, error) {
	verifyCtx, keyFetch := withKeyFetchProbe(ctx)
	verified, err := c.verifyIDToken(verifyCtx, verifier, raw)
	if err != nil && keyFetch.err == nil {
		return "", newSessionIntegrityError("refreshed ID token validation failed", err)
	}
	if err != nil {
		if _, err := currentIDTokenSubject(snapshot); err != nil {
			return "", err
		}
		// Logged whether or not this attempt goes on to commit: a newer
		// generation may have replaced it meanwhile.
		c.logger.Warn(
			"could not fetch the provider's signing keys; discarding the "+
				"refreshed ID token unverified",
			"error", keyFetch.err,
		)
		return snapshot.IDToken, nil
	}
	if verified.Subject == "" {
		return "", newSessionIntegrityError("refreshed ID token subject is empty", nil)
	}
	subject, err := currentIDTokenSubject(snapshot)
	if err != nil {
		return "", err
	}
	if verified.Subject != subject {
		return "", newSessionIntegrityError("refreshed ID token subject changed", nil)
	}
	return raw, nil
}

// currentIDTokenSubject reads the subject of the ID token the refresh started
// from. Every error it returns is a session-integrity failure.
func currentIDTokenSubject(snapshot *TokenState) (string, error) {
	if snapshot.IDToken == "" {
		return "", newSessionIntegrityError("current ID token unavailable during refresh", nil)
	}
	claims, err := DecodeIDToken(snapshot.IDToken)
	if err != nil {
		return "", newSessionIntegrityError("current ID token claims unavailable during refresh", err)
	}
	if claims.Subject == "" {
		return "", newSessionIntegrityError("current ID token subject is empty during refresh", nil)
	}
	return claims.Subject, nil
}

// graceRemains reports whether state's grace period is still running at now.
func (c *Client) graceRemains(state *TokenState, now time.Time) bool {
	graceEnd, ok := c.graceEnd(state)
	return ok && now.Before(graceEnd)
}

// graceEnd returns when state's grace period ends, and false when it has none.
func (c *Client) graceEnd(state *TokenState) (time.Time, bool) {
	if c.config.GracePeriod <= 0 || state.LastAuthAt.IsZero() {
		return time.Time{}, false
	}
	return state.LastAuthAt.Add(c.config.GracePeriod), true
}

// refreshFailure suppresses stale failures from a refresh request that was
// superseded while its network or verification work was in flight.
func (c *Client) refreshFailure(revision uint64, err error) (TokenState, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.stateRevision != revision {
		return c.state, nil
	}
	return TokenState{}, err
}
