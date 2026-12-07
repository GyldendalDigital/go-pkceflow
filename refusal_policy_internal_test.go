package pkceflow

import (
	"errors"
	"strings"
	"testing"
	"time"
)

// Every refresh failure goes through refreshFailureDisposition. #99's
// classification refinements belong here as new rows.
func TestRefreshFailureDisposition(t *testing.T) {
	refused := &AuthError{Code: "invalid_grant"}
	tests := []struct {
		name           string
		err            error
		outcomeUnknown bool
		facts          refusalFacts
		want           refreshDisposition
	}{
		{name: "transport failure", err: errors.New("dial tcp: connection refused"), want: refreshRetry},
		{name: "answer lost", err: errors.New("connection reset"), outcomeUnknown: true, want: refreshRetryInconclusive},
		{name: "response without an OAuth code", err: &AuthError{Code: "token_endpoint_error"}, want: refreshRetry},
		{name: "invalid_request", err: &AuthError{Code: "invalid_request"}, want: refreshRetry},
		{name: "marker not saved", err: &refreshInFlightSaveError{cause: errors.New("locked")}, want: refreshRetry},
		{name: "invalid_client", err: &AuthError{Code: "invalid_client"}, want: refreshPark},
		{name: "unauthorized_client", err: &AuthError{Code: "unauthorized_client"}, want: refreshPark},
		{name: "integrity", err: newSessionIntegrityError("subject changed", nil), want: refreshIntegrity},

		{name: "ends session: refusal", err: refused, want: refreshRevoked},
		{name: "ends session: inconclusive", err: refused,
			facts: refusalFacts{inconclusive: true}, want: refreshPark},
		{name: "ends session: superseded", err: refused,
			facts: refusalFacts{superseded: true}, want: refreshPark},
		{name: "ends session: grace left changes nothing", err: refused,
			facts: refusalFacts{graceRemains: true}, want: refreshRevoked},

		{name: "keeps grace: refusal", err: refused,
			facts: refusalFacts{policy: RefusalKeepsGrace, graceRemains: true}, want: refreshNeedsLogin},
		{name: "keeps grace: inconclusive", err: refused,
			facts: refusalFacts{policy: RefusalKeepsGrace, graceRemains: true, inconclusive: true}, want: refreshNeedsLogin},
		{name: "keeps grace: superseded", err: refused,
			facts: refusalFacts{policy: RefusalKeepsGrace, graceRemains: true, superseded: true}, want: refreshPark},
		{name: "keeps grace: superseded and inconclusive", err: refused,
			facts: refusalFacts{policy: RefusalKeepsGrace, graceRemains: true, superseded: true, inconclusive: true}, want: refreshPark},
		{name: "keeps grace: no grace left", err: refused,
			facts: refusalFacts{policy: RefusalKeepsGrace}, want: refreshRevoked},
		{name: "keeps grace: no grace left, inconclusive", err: refused,
			facts: refusalFacts{policy: RefusalKeepsGrace, inconclusive: true}, want: refreshPark},
		{name: "keeps grace: invalid_client unchanged", err: &AuthError{Code: "invalid_client"},
			facts: refusalFacts{policy: RefusalKeepsGrace, graceRemains: true}, want: refreshPark},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			asked := false
			got := refreshFailureDisposition(tt.err, tt.outcomeUnknown, func() refusalFacts {
				asked = true
				return tt.facts
			})
			if got != tt.want {
				t.Fatalf("disposition = %d, want %d", got, tt.want)
			}
			if wantAsked := isCredentialRefusedError(tt.err); asked != wantAsked {
				t.Fatalf("refusal facts consulted = %v, want %v", asked, wantAsked)
			}
		})
	}
}

// newNeedsLoginClient returns a client holding a needs-login session whose
// access token expired a minute ago, in grace until authenticatedAt plus 30
// days, with the store holding the same session.
func newNeedsLoginClient(t *testing.T, emitter EventEmitter) (*Client, TokenState, *manualRefreshClock) {
	t.Helper()
	client, state := newGraceClientForEndpoint(t, "http://unused.invalid/token", emitter)
	client.config.RefreshRefusal = RefusalKeepsGrace
	needs := TokenState{
		AccessToken: state.AccessToken,
		IDToken:     state.IDToken,
		ExpiresAt:   state.ExpiresAt,
		LastAuthAt:  state.LastAuthAt,
		NeedsLogin:  true,
	}
	client.mu.Lock()
	client.advanceStateLocked(&needs)
	client.mu.Unlock()
	if err := client.store.Save(needs); err != nil {
		t.Fatalf("seed store: %v", err)
	}
	clock, ok := client.clock.(*manualRefreshClock)
	if !ok {
		t.Fatal("grace client does not use the manual clock")
	}
	return client, needs, clock
}

// In memory, a needs-login session keeps its access token until it expires,
// then stays usable in grace without handing out the expired token, and asks
// for sign-in until grace runs out.
func TestNeedsLoginSessionAcrossItsLifetime(t *testing.T) {
	client, state, clock := newNeedsLoginClient(t, &recordingTestEmitter{})
	ctx := t.Context()
	graceEnd := state.LastAuthAt.Add(client.config.GracePeriod)

	clock.set(state.ExpiresAt.Add(-time.Minute))
	if got := client.AccessToken(ctx); got != state.AccessToken {
		t.Fatalf("AccessToken before expiry = %q, want the access token", got)
	}
	if status := client.AuthStatus(); !status.Valid || !status.NeedsLogin || !status.CanUseApp {
		t.Fatalf("AuthStatus before expiry = %+v, want valid with NeedsLogin", status)
	}

	clock.set(state.ExpiresAt.Add(time.Minute))
	if got := client.AccessToken(ctx); got != "" {
		t.Fatalf("AccessToken after expiry = %q, want none", got)
	}
	if status := client.AuthStatus(); status.Valid || !status.GraceMode || !status.NeedsLogin || !status.CanUseApp {
		t.Fatalf("AuthStatus after expiry = %+v, want grace with NeedsLogin", status)
	}

	clock.set(graceEnd)
	if status := client.AuthStatus(); status != (AuthStatusResult{}) {
		t.Fatalf("AuthStatus at grace end = %+v, want the zero result", status)
	}
}

// The supervisor waits for the needs-login session's grace end, without Init,
// then ends the session once.
func TestRefreshLoopEndsNeedsLoginSessionAtGraceEnd(t *testing.T) {
	emitter := &recordingTestEmitter{}
	client, state, clock := newNeedsLoginClient(t, emitter)
	client.oauth2 = nil // Init has not run
	client.mu.Lock()
	revision := client.stateRevision
	client.mu.Unlock()
	graceEnd := state.LastAuthAt.Add(client.config.GracePeriod)

	clock.set(graceEnd.Add(-time.Second))
	if action := client.nextRefreshLoopAction(clock.Now()); action.kind != refreshLoopWait || !action.due.Equal(graceEnd) {
		t.Fatalf("action before grace end = %+v, want a wait until %v", action, graceEnd)
	}

	clock.set(graceEnd)
	// An action for an earlier generation ends nothing.
	client.endNeedsLogin(revision - 1)
	if stored, _ := client.store.Load(); stored != state || emitter.count(EventSessionExpired) != 0 {
		t.Fatalf("a stale action ended the session (stored %+v)", stored)
	}
	action := client.nextRefreshLoopAction(clock.Now())
	if action.kind != refreshLoopEndNeedsLogin || action.revision != revision {
		t.Fatalf("action at grace end = %+v, want to end revision %d", action, revision)
	}
	client.endNeedsLogin(action.revision)
	client.endNeedsLogin(action.revision)

	refused := TokenState{IDToken: state.IDToken}
	client.mu.Lock()
	held := client.state
	client.mu.Unlock()
	if held != refused {
		t.Fatalf("state = %+v, want the refused session", held)
	}
	if stored, _ := client.store.Load(); stored != refused {
		t.Fatalf("stored state = %+v, want the refused session", stored)
	}
	if got := emitter.count(EventSessionExpired); got != 1 {
		t.Fatalf("EventSessionExpired emitted %d times, want once", got)
	}
	if action := client.nextRefreshLoopAction(clock.Now()); action.kind != refreshLoopWait || !action.due.IsZero() {
		t.Fatalf("action after the end = %+v, want an idle wait", action)
	}
}

// Ending the session writes the store only over this generation; anything else
// may be another Client's newer session.
func TestEndNeedsLoginWritesOnlyItsOwnSession(t *testing.T) {
	tests := []struct {
		name       string
		onDisk     func(held TokenState) TokenState
		saveFailed bool
		loadFails  bool
		wantSaved  bool
	}{
		{name: "store holds this session", onDisk: func(held TokenState) TokenState { return held }, wantSaved: true},
		{name: "store cannot be read", onDisk: func(held TokenState) TokenState { return held }, loadFails: true, wantSaved: true},
		{name: "another Client signed in", onDisk: func(held TokenState) TokenState {
			return TokenState{
				AccessToken:  "access-fresh",
				RefreshToken: "refresh-fresh",
				IDToken:      held.IDToken,
				ExpiresAt:    held.ExpiresAt.Add(time.Hour),
				LastAuthAt:   held.LastAuthAt.Add(time.Hour),
			}
		}},
		{name: "another Client logged out", onDisk: func(TokenState) TokenState { return TokenState{} }},
		{name: "another Client's needs-login session", onDisk: func(held TokenState) TokenState {
			held.LastAuthAt = held.LastAuthAt.Add(time.Hour)
			return held
		}},
		{name: "own Save pending, store behind", saveFailed: true, wantSaved: true, onDisk: func(held TokenState) TokenState {
			return TokenState{
				AccessToken:  held.AccessToken,
				RefreshToken: "refresh-old",
				IDToken:      held.IDToken,
				ExpiresAt:    held.ExpiresAt,
				LastAuthAt:   held.LastAuthAt,
			}
		}},
		{name: "own Save pending, store newer", saveFailed: true, onDisk: func(held TokenState) TokenState {
			return TokenState{
				RefreshToken: "refresh-newer",
				IDToken:      held.IDToken,
				LastAuthAt:   held.LastAuthAt.Add(time.Hour),
			}
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			emitter := &recordingTestEmitter{}
			client, held, clock := newNeedsLoginClient(t, emitter)
			store := &countingLoadFailStore{}
			onDisk := tt.onDisk(held)
			if err := store.memoryStore.Save(onDisk); err != nil {
				t.Fatalf("seed store: %v", err)
			}
			store.loadFails = tt.loadFails
			client.store = store
			client.mu.Lock()
			revision := client.stateRevision
			if tt.saveFailed {
				client.mu.Unlock()
				client.recordPersistenceSaveResult(revision, errors.New("store locked"), clock.Now())
			} else {
				client.mu.Unlock()
			}

			client.endNeedsLogin(revision)

			stored, _ := store.memoryStore.Load()
			want := onDisk
			if tt.wantSaved {
				want = TokenState{IDToken: held.IDToken}
			}
			if saved := store.saves > 0; saved != tt.wantSaved {
				t.Fatalf("store written = %v, want %v (stored %+v)", saved, tt.wantSaved, stored)
			}
			if stored != want {
				t.Fatalf("stored state = %+v, want %+v", stored, want)
			}
			if got := emitter.count(EventSessionExpired); got != 1 {
				t.Fatalf("EventSessionExpired emitted %d times, want once", got)
			}
		})
	}
}

type countingLoadFailStore struct {
	memoryStore
	loadFails bool
	saves     int
}

func (s *countingLoadFailStore) Save(state TokenState) error { //nolint:gocritic // hugeParam: matches the TokenPersistence interface
	s.saves++
	return s.memoryStore.Save(state)
}

func (s *countingLoadFailStore) Load() (TokenState, error) {
	if s.loadFails {
		return TokenState{}, errors.New("store unreadable")
	}
	return s.memoryStore.Load()
}

// Under RefusalKeepsGrace, the needs-login session is written to the store
// unless the store shows another Client sharing it ended this session: then it
// is held in memory only, so a usable session is not written back. A store that
// cannot be read, or one behind this generation's own failed Save, is no such
// evidence.
func TestKeepsGraceRefusalWritesOnlyOverItsOwnSession(t *testing.T) {
	tests := []struct {
		name       string
		emptied    bool
		saveFailed bool
		loadFails  bool
		wantSaved  bool
	}{
		{name: "store holds this session", wantSaved: true},
		{name: "another Client emptied the store", emptied: true},
		{name: "store behind this session's failed Save", emptied: true, saveFailed: true, wantSaved: true},
		{name: "store cannot be read", loadFails: true, wantSaved: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			emitter := &recordingTestEmitter{}
			client, state := newGraceClientForEndpoint(t, "http://unused.invalid/token", emitter)
			client.config.RefreshRefusal = RefusalKeepsGrace
			store := &countingLoadFailStore{loadFails: tt.loadFails}
			if !tt.emptied {
				if err := store.memoryStore.Save(state); err != nil {
					t.Fatalf("seed store: %v", err)
				}
			}
			client.store = store
			client.mu.Lock()
			revision := client.stateRevision
			client.mu.Unlock()
			if tt.saveFailed {
				client.recordPersistenceSaveResult(revision, errors.New("store locked"), client.now())
			}
			attempt := &refreshAttempt{revision: revision, snapshot: state}

			if !client.commitCredentialRefusal(attempt, &AuthError{Code: "invalid_grant"}) {
				t.Fatal("no event enqueued for the refusal")
			}
			client.drainEvents()

			client.mu.Lock()
			held := client.state
			client.mu.Unlock()
			if !held.NeedsLogin || held.RefreshToken != "" {
				t.Fatalf("state = %+v, want a needs-login session", held)
			}
			if got := emitter.count(EventReauthRequired); got != 1 {
				t.Fatalf("EventReauthRequired emitted %d times, want once", got)
			}
			stored, _ := store.memoryStore.Load()
			if saved := store.saves > 0; saved != tt.wantSaved || stored.NeedsLogin != tt.wantSaved {
				t.Fatalf("store written = %v, stored %+v; want written %v", saved, stored, tt.wantSaved)
			}
		})
	}
}

// A refusal for a generation that was already replaced commits nothing, and
// still records the policy, so finishRefreshAttempt decides it under the
// configured one.
func TestRefusalOfReplacedGenerationRecordsPolicy(t *testing.T) {
	client, state := newGraceClientForEndpoint(t, "http://unused.invalid/token", &recordingTestEmitter{})
	client.config.RefreshRefusal = RefusalKeepsGrace
	client.mu.Lock()
	stale := client.stateRevision
	newer := state
	newer.RefreshToken = "refresh-newer"
	client.advanceStateLocked(&newer)
	client.mu.Unlock()
	attempt := &refreshAttempt{revision: stale, snapshot: state}

	if client.commitCredentialRefusal(attempt, &AuthError{Code: "invalid_grant"}) {
		t.Fatal("an event was enqueued for a replaced generation")
	}
	if attempt.refusal.policy != RefusalKeepsGrace {
		t.Fatalf("recorded policy = %v, want RefusalKeepsGrace", attempt.refusal.policy)
	}
	if stored, _ := client.store.Load(); stored != state {
		t.Fatalf("stored state = %+v, want it untouched", stored)
	}
}

// A store whose Load fails proves nothing, even if it hands back a state that
// looks newer alongside the error: the refusal is not treated as superseded.
func TestRefusalIgnoresStateFromFailedLoad(t *testing.T) {
	client, state := newGraceClientForEndpoint(t, "http://unused.invalid/token", &recordingTestEmitter{})
	newer := state
	newer.RefreshToken = "refresh-newer"
	newer.LastAuthAt = state.LastAuthAt.Add(time.Hour)
	client.store = &partialLoadStore{state: newer}
	client.mu.Lock()
	revision := client.stateRevision
	client.mu.Unlock()
	attempt := &refreshAttempt{revision: revision, snapshot: state}

	client.commitCredentialRefusal(attempt, &AuthError{Code: "invalid_grant"})

	if attempt.refusal.superseded {
		t.Fatal("a failed Load was taken as evidence of a newer refresh token")
	}
}

// partialLoadStore returns a state together with an error from Load.
type partialLoadStore struct {
	memoryStore
	state TokenState
}

func (s *partialLoadStore) Load() (TokenState, error) {
	return s.state, errors.New("store partly unreadable")
}

// With grace already run out, RefusalKeepsGrace has nothing left to keep: the
// refusal ends the session as RefusalEndsSession does.
func TestKeepsGraceRefusalAfterGraceRanOutEndsSession(t *testing.T) {
	emitter := &recordingTestEmitter{}
	client, state := newGraceClientForEndpoint(t, "http://unused.invalid/token", emitter)
	client.config.RefreshRefusal = RefusalKeepsGrace
	client.clock.(*manualRefreshClock).set(state.LastAuthAt.Add(client.config.GracePeriod))
	client.mu.Lock()
	revision := client.stateRevision
	client.mu.Unlock()
	attempt := &refreshAttempt{revision: revision, snapshot: state}

	if !client.commitCredentialRefusal(attempt, &AuthError{Code: "invalid_grant"}) {
		t.Fatal("no event enqueued for the refusal")
	}
	client.drainEvents()

	refused := TokenState{IDToken: state.IDToken}
	if stored, _ := client.store.Load(); stored != refused {
		t.Fatalf("stored state = %+v, want the refused session", stored)
	}
	if emitter.count(EventSessionExpired) != 1 || emitter.count(EventReauthRequired) != 0 {
		t.Fatalf("events = %v, want only EventSessionExpired", emitter.snapshot())
	}
}

func TestConfigRefreshRefusalPolicy(t *testing.T) {
	cfg := Config{IssuerURL: "https://idp.example", ClientID: "app", RefreshRefusal: RefusalKeepsGrace + 1}
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "RefreshRefusalPolicy(2)") {
		t.Fatalf("Validate = %v, want an unknown-policy error", err)
	}
	cfg.RefreshRefusal = RefusalKeepsGrace
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate: %v", err)
	}
	if s := cfg.RedactedString(); !strings.Contains(s, "RefreshRefusal: RefusalKeepsGrace") {
		t.Fatalf("RedactedString = %s, want the policy", s)
	}
	var zero Config
	if zero.RefreshRefusal != RefusalEndsSession {
		t.Fatal("the zero Config does not default to RefusalEndsSession")
	}
}
