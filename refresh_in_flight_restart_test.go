package pkceflow_test

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	pkceflow "github.com/GyldendalDigital/go-pkceflow"
	"github.com/GyldendalDigital/go-pkceflow/oidctest"
)

// The provider processed a refresh and rotated the refresh token, but the
// outcome never reached the store before the app ended. After a restart the
// stored token is spent, and the provider refuses it. That refusal says nothing
// about revocation, so the restarted app must keep grace and stop presenting
// the spent token.
func TestRefresh_RestartAfterUnsavedOutcomeKeepsSession(t *testing.T) {
	tests := []struct {
		name string
		// failCommit makes the store reject the refreshed state, instead of the
		// app being killed while the refresh is in flight.
		failCommit bool
	}{
		{name: "app killed while the refresh was in flight"},
		{name: "refreshed state could not be saved", failCommit: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			idp := oidctest.NewFakeIDP(t,
				oidctest.WithClientID("test-app"),
				oidctest.WithRedirectURI(jwksTestRedirectURI),
				oidctest.WithAccessTTL(5*time.Second), // inside the 30s freshness buffer, so every AccessToken refreshes
			)
			ctx := context.Background()

			store := &commitFailingStore{}
			// Only the lost response relies on the first app's timeout.
			timeout := 200 * time.Millisecond
			if tt.failCommit {
				timeout = 0
			}
			first := newInFlightTestClient(t, idp, store, nil, timeout)
			if err := first.Login(ctx); err != nil {
				t.Fatalf("Login: %v", err)
			}
			before, err := store.Load()
			if err != nil {
				t.Fatalf("load after Login: %v", err)
			}

			if tt.failCommit {
				store.failCommits.Store(true)
				first.AccessToken(ctx)
			} else {
				// The provider holds its response, so the first app is still
				// waiting when it is killed. Its store is copied at that point.
				processed := idp.LoseNextRefreshResponse(oidctest.ResponseLossHang)
				done := make(chan struct{})
				go func() {
					defer close(done)
					first.AccessToken(ctx)
				}()
				select {
				case <-processed:
				case <-time.After(2 * time.Second):
					t.Fatal("the provider did not process the refresh")
				}
				t.Cleanup(func() { <-done })
			}
			if got := len(idp.Recorder.RecordsFor("/token")); got != 2 {
				t.Fatalf("token requests = %d, want the code exchange and the refresh", got)
			}

			onDisk, err := store.Load()
			if err != nil {
				t.Fatalf("load the first app's store: %v", err)
			}
			if onDisk.RefreshToken != before.RefreshToken || !onDisk.RefreshInFlight {
				t.Fatal("the store does not hold the pre-refresh state marked in flight")
			}

			// The restarted app reads what the first one left on disk.
			restartedStore := &oidctest.MemoryStore{}
			if err := restartedStore.Save(onDisk); err != nil {
				t.Fatalf("seed the restarted app's store: %v", err)
			}
			emitter := &oidctest.RecordingEmitter{}
			restarted := newInFlightTestClient(t, idp, restartedStore, emitter, 0)
			if restored, err := restarted.RestoreSession(); err != nil || !restored {
				t.Fatalf("RestoreSession = %v, %v; want the stored session", restored, err)
			}
			idp.Recorder.Reset()

			if got := restarted.AccessToken(ctx); got != before.AccessToken {
				t.Fatalf("AccessToken after the refusal = %q, want the stored token", got)
			}
			if got := len(idp.Recorder.RecordsFor("/token")); got != 1 {
				t.Fatalf("token requests = %d, want the one refusal", got)
			}
			if emitter.HasEvent(pkceflow.EventSessionExpired) {
				t.Fatal("EventSessionExpired emitted for the refusal of a spent token")
			}
			after, err := restartedStore.Load()
			if err != nil {
				t.Fatalf("load after the refusal: %v", err)
			}
			if after.RefreshToken != before.RefreshToken {
				t.Fatal("stored state changed; the refusal was committed as authoritative")
			}
			if status := restarted.AuthStatus(); !status.CanUseApp {
				t.Fatalf("AuthStatus = %+v, want the session still usable", status)
			}
			restarted.AccessToken(ctx)
			if got := len(idp.Recorder.RecordsFor("/token")); got != 1 {
				t.Fatalf("token requests went to %d; the spent token was presented again", got)
			}
		})
	}
}

// When the marker cannot be saved, the refresh token is not sent: on a provider
// that rotates refresh tokens, its replacement could not have been saved either.
// The stored token stays valid and refreshes once the store recovers.
func TestRefresh_NotSentWhenStateCannotBeSaved(t *testing.T) {
	idp := oidctest.NewFakeIDP(t,
		oidctest.WithClientID("test-app"),
		oidctest.WithRedirectURI(jwksTestRedirectURI),
		oidctest.WithAccessTTL(5*time.Second), // inside the 30s freshness buffer, so every AccessToken refreshes
	)
	ctx := context.Background()
	store := &saveRecordingStore{}
	emitter := &oidctest.RecordingEmitter{}
	client := newInFlightTestClient(t, idp, store, emitter, 0)
	if err := client.Login(ctx); err != nil {
		t.Fatalf("Login: %v", err)
	}
	before, err := store.Load()
	if err != nil {
		t.Fatalf("load after Login: %v", err)
	}
	statusBefore := client.AuthStatus()
	idp.Recorder.Reset()
	emitter.Reset()

	store.SetSaveErr(errors.New("store locked"))
	if got := client.AccessToken(ctx); got != before.AccessToken {
		t.Fatalf("AccessToken = %q, want the current token", got)
	}
	if got := len(idp.Recorder.RecordsFor("/token")); got != 0 {
		t.Fatalf("token requests = %d, want none while the store cannot be written", got)
	}
	if after, _ := store.Load(); after != before {
		t.Fatal("stored state changed")
	}
	// GraceDaysLeft is floored from the wall clock. On Windows' coarse clock
	// the first read can share LastAuthAt's tick and see a whole 30 days, so a
	// later read may be one lower without the grace anchor having moved.
	status := client.AuthStatus()
	if status.Valid != statusBefore.Valid || status.GraceMode != statusBefore.GraceMode ||
		status.CanUseApp != statusBefore.CanUseApp ||
		status.GraceDaysLeft > statusBefore.GraceDaysLeft ||
		status.GraceDaysLeft < statusBefore.GraceDaysLeft-1 {
		t.Fatalf("AuthStatus = %+v, want it unchanged from %+v", status, statusBefore)
	}
	if events := emitter.Events(); len(events) != 0 {
		t.Fatalf("events = %+v, want none", events)
	}

	store.SetSaveErr(nil)
	store.resetSaved()
	if got := client.AccessToken(ctx); got == "" || got == before.AccessToken {
		t.Fatalf("AccessToken after the store recovered = %q, want a refreshed token", got)
	}
	// The failed attempt did not count as saved: the refresh after recovery
	// saved the marker first, then the refreshed state.
	if saved := store.savedMarkers(); len(saved) != 2 || !saved[0] || saved[1] {
		t.Fatalf("saved RefreshInFlight values = %v, want [true false]", saved)
	}
	after, err := store.Load()
	if err != nil {
		t.Fatalf("load after the refresh: %v", err)
	}
	if after.RefreshToken == before.RefreshToken || after.RefreshInFlight {
		t.Fatal("the store does not hold the refreshed state with the marker cleared")
	}
}

// newInFlightTestClient returns an initialized Client. timeout bounds its HTTP
// requests; zero leaves them unbounded, so a loaded machine cannot turn an
// ordinary request into a lost response.
func newInFlightTestClient(
	t *testing.T,
	idp *oidctest.FakeIDPServer,
	store pkceflow.TokenPersistence,
	emitter pkceflow.EventEmitter,
	timeout time.Duration,
) *pkceflow.Client {
	t.Helper()
	if emitter == nil {
		emitter = &oidctest.RecordingEmitter{}
	}
	client, err := pkceflow.New(pkceflow.Config{
		IssuerURL:   idp.IssuerURL(),
		ClientID:    "test-app",
		GracePeriod: 30 * 24 * time.Hour,
	}, oidctest.NewFakeFlowHandler(idp, jwksTestRedirectURI),
		pkceflow.WithTokenPersistence(store),
		pkceflow.WithEventEmitter(emitter),
		pkceflow.WithHTTPClient(&http.Client{Timeout: timeout}),
	)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := client.Init(context.Background()); err != nil {
		t.Fatalf("Init: %v", err)
	}
	return client
}

// commitFailingStore keeps the in-flight marker but, once armed, rejects every
// other Save, so the state a refresh commits never reaches it.
type commitFailingStore struct {
	oidctest.MemoryStore
	failCommits atomic.Bool
}

func (s *commitFailingStore) Save(state pkceflow.TokenState) error { //nolint:gocritic // hugeParam: interface requires value parameter
	if s.failCommits.Load() && !state.RefreshInFlight {
		return errors.New("store unwritable")
	}
	return s.MemoryStore.Save(state)
}

// A session-integrity failure means the provider answered, so the outcome is
// known and the session fails closed. The marker must not outlive it: after a
// restart, the provider's refusal of the token that answer spent stays
// authoritative instead of reopening grace.
func TestRefresh_IntegrityFailureClearsMarkerAcrossRestart(t *testing.T) {
	idp := oidctest.NewFakeIDP(t,
		oidctest.WithClientID("test-app"),
		oidctest.WithRedirectURI(jwksTestRedirectURI),
		oidctest.WithAccessTTL(5*time.Second), // inside the 30s freshness buffer, so every AccessToken refreshes
	)
	ctx := context.Background()
	store := &oidctest.MemoryStore{}
	first := newInFlightTestClient(t, idp, store, nil, 0)
	if err := first.Login(ctx); err != nil {
		t.Fatalf("Login: %v", err)
	}
	before, err := store.Load()
	if err != nil {
		t.Fatalf("load after Login: %v", err)
	}

	// The provider rotates the token and returns an ID token for another client.
	idp.SetForceAzp("some-other-app")
	if got := first.AccessToken(ctx); got != "" {
		t.Fatalf("AccessToken after the integrity failure = %q, want none", got)
	}
	idp.SetForceAzp("")
	onDisk, err := store.Load()
	if err != nil {
		t.Fatalf("load after the integrity failure: %v", err)
	}
	if onDisk.RefreshToken != before.RefreshToken || onDisk.RefreshInFlight {
		t.Fatal("the store does not hold the pre-refresh state with the marker cleared")
	}

	restartedStore := &oidctest.MemoryStore{}
	if err := restartedStore.Save(onDisk); err != nil {
		t.Fatalf("seed the restarted app's store: %v", err)
	}
	emitter := &oidctest.RecordingEmitter{}
	restarted := newInFlightTestClient(t, idp, restartedStore, emitter, 0)
	if restored, err := restarted.RestoreSession(); err != nil || !restored {
		t.Fatalf("RestoreSession = %v, %v; want the stored session", restored, err)
	}
	if got := restarted.AccessToken(ctx); got != "" {
		t.Fatalf("AccessToken after the refusal = %q, want none", got)
	}
	if !emitter.HasEvent(pkceflow.EventSessionExpired) {
		t.Fatal("EventSessionExpired not emitted for the refusal of the spent token")
	}
	if status := restarted.AuthStatus(); status.CanUseApp {
		t.Fatalf("AuthStatus = %+v, want the session ended", status)
	}
}

// saveRecordingStore is a FailingStore that records RefreshInFlight for each
// Save it accepts.
type saveRecordingStore struct {
	oidctest.FailingStore
	mu    sync.Mutex
	saved []bool
}

func (s *saveRecordingStore) Save(state pkceflow.TokenState) error { //nolint:gocritic // hugeParam: interface requires value parameter
	if err := s.FailingStore.Save(state); err != nil {
		return err
	}
	s.mu.Lock()
	s.saved = append(s.saved, state.RefreshInFlight)
	s.mu.Unlock()
	return nil
}

func (s *saveRecordingStore) resetSaved() {
	s.mu.Lock()
	s.saved = nil
	s.mu.Unlock()
}

func (s *saveRecordingStore) savedMarkers() []bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.saved)
}
