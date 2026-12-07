package pkceflow

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// The stored state is marked in flight before the refresh token is sent, and
// only a saved outcome clears the mark. A failure leaves it, whether or not the
// request may have reached the provider.
func TestRefreshMarksStoredStateInFlightUntilItsOutcomeIsSaved(t *testing.T) {
	tests := []struct {
		name string
		// respond answers the token request; nil means the request never
		// leaves the client.
		respond          func(http.ResponseWriter)
		wantMarker       bool
		wantRefreshToken string
	}{
		{
			name: "refreshed",
			respond: func(w http.ResponseWriter) {
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, `{"access_token":"access-new","refresh_token":"refresh-new","token_type":"Bearer","expires_in":3600}`)
			},
			wantRefreshToken: "refresh-new",
		},
		{
			name: "refused",
			respond: func(w http.ResponseWriter) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusBadRequest)
				_, _ = io.WriteString(w, `{"error":"invalid_grant"}`)
			},
			wantRefreshToken: "",
		},
		{
			name: "response lost",
			respond: func(w http.ResponseWriter) {
				w.Header().Set("Content-Type", "text/html")
				w.WriteHeader(http.StatusBadGateway)
				_, _ = io.WriteString(w, "<html>bad gateway</html>")
			},
			wantMarker:       true,
			wantRefreshToken: "refresh-old",
		},
		{
			name: "provider error code",
			respond: func(w http.ResponseWriter) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusServiceUnavailable)
				_, _ = io.WriteString(w, `{"error":"temporarily_unavailable"}`)
			},
			wantMarker:       true,
			wantRefreshToken: "refresh-old",
		},
		{
			name:             "never sent",
			wantMarker:       true,
			wantRefreshToken: "refresh-old",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			client, state := newGraceClientForEndpoint(t, "http://unused.invalid/token", &recordingTestEmitter{})
			var requests, markedWhenSent atomic.Int32
			if tt.respond == nil {
				setTokenEndpoint(client, "http://token.example/token", dialFailingClient(
					&net.OpError{Op: "dial", Net: "tcp", Err: syscall.ECONNREFUSED},
				))
			} else {
				setTokenEndpoint(client, tokenTestServer(t, func(w http.ResponseWriter, r *http.Request) {
					_, _ = io.Copy(io.Discard, r.Body)
					requests.Add(1)
					if stored, err := client.store.Load(); err == nil &&
						stored.RefreshInFlight && stored.RefreshToken == state.RefreshToken {
						markedWhenSent.Add(1)
					}
					tt.respond(w)
				}), freshHTTPClient())
			}

			client.AccessToken(context.Background())
			waitForRefreshAttemptIdle(t, client)

			if requests.Load() != markedWhenSent.Load() {
				t.Fatalf("%d of %d token requests were sent without the stored state marked in flight",
					requests.Load()-markedWhenSent.Load(), requests.Load())
			}
			stored, err := client.store.Load()
			if err != nil {
				t.Fatalf("Load: %v", err)
			}
			if stored.RefreshInFlight != tt.wantMarker || stored.RefreshToken != tt.wantRefreshToken {
				t.Fatalf("stored RefreshInFlight=%v RefreshToken=%q, want %v %q",
					stored.RefreshInFlight, stored.RefreshToken, tt.wantMarker, tt.wantRefreshToken)
			}
			client.mu.Lock()
			inMemory := client.state.RefreshInFlight
			client.mu.Unlock()
			if inMemory {
				t.Fatal("the in-memory state carries the marker")
			}
		})
	}
}

// A restored marker means an earlier process may have spent the restored
// refresh token, so the provider's refusal of it must keep grace.
func TestRestoredInFlightMarkerMakesRefusalInconclusive(t *testing.T) {
	for _, marked := range []bool{true, false} {
		name := "marked in flight"
		if !marked {
			name = "not marked"
		}
		t.Run(name, func(t *testing.T) {
			emitter := &recordingTestEmitter{}
			client, state := newGraceClientForEndpoint(t, "http://unused.invalid/token", emitter)
			stored := state
			stored.RefreshInFlight = marked
			if err := client.store.Save(stored); err != nil {
				t.Fatalf("seed store: %v", err)
			}
			// A new process starts with nothing in memory.
			client.mu.Lock()
			client.state = TokenState{}
			client.mu.Unlock()

			if restored, err := client.RestoreSession(); err != nil || !restored {
				t.Fatalf("RestoreSession = %v, %v; want the stored session", restored, err)
			}
			client.mu.Lock()
			inMemory := client.state
			client.mu.Unlock()
			if inMemory != state {
				t.Fatalf("restored state = %+v, want %+v without the marker", inMemory, state)
			}

			assertRefusalAfterFailedRefresh(t, client, emitter, &state, marked)
		})
	}
}

// AccessToken tries a refresh on every call once the access token has expired.
// Offline, each of those fails before sending, and none may rewrite the store.
func TestInFlightMarkerIsSavedOncePerGeneration(t *testing.T) {
	client, state := newGraceClientForEndpoint(t, "http://unused.invalid/token", &recordingTestEmitter{})
	store := &countingSaveStore{}
	if err := store.memoryStore.Save(state); err != nil {
		t.Fatalf("seed store: %v", err)
	}
	client.store = store
	setTokenEndpoint(client, "http://token.example/token", dialFailingClient(
		&net.OpError{Op: "dial", Net: "tcp", Err: syscall.ECONNREFUSED},
	))

	for range 3 {
		if token := client.AccessToken(context.Background()); token != state.AccessToken {
			t.Fatalf("AccessToken = %q, want the grace token %q", token, state.AccessToken)
		}
	}
	if saves := store.saves.Load(); saves != 1 {
		t.Fatalf("store saved %d times for three refreshes of one generation, want 1", saves)
	}
	if stored, _ := store.Load(); !stored.RefreshInFlight {
		t.Fatal("stored state is not marked in flight")
	}
}

// Once the marker is saved, a pending retry for the same generation would save
// it again without the marker, erasing it while the request is out.
func TestInFlightMarkerSaveCancelsPendingPersistenceRetry(t *testing.T) {
	client, _ := newGraceClientForEndpoint(t, "http://unused.invalid/token", &recordingTestEmitter{})
	client.mu.Lock()
	revision := client.stateRevision
	client.mu.Unlock()
	client.recordPersistenceSaveResult(revision, errors.New("store unavailable"), client.now())
	client.mu.Lock()
	retryAt := client.persistenceRetry.retryAt
	client.mu.Unlock()
	// The persistence supervisor claims the retry, but runs it only later.
	action := client.nextPersistenceRetryAction(retryAt)
	if !action.claimed {
		t.Fatal("persistence retry was not claimed")
	}

	setTokenEndpoint(client, tokenTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.WriteHeader(http.StatusBadGateway)
	}), freshHTTPClient())
	client.AccessToken(context.Background())
	waitForRefreshAttemptIdle(t, client)
	client.retryPersistence(context.Background(), action)

	stored, err := client.store.Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !stored.RefreshInFlight {
		t.Fatal("a persistence retry erased the in-flight marker")
	}
	client.mu.Lock()
	pending := client.persistenceRetry.valid
	client.mu.Unlock()
	if pending {
		t.Fatal("persistence retry still pending although the store holds the generation")
	}
}

// The marker must never overwrite a newer generation.
func TestInFlightMarkerIsNotSavedForReplacedGeneration(t *testing.T) {
	client, state := newGraceClientForEndpoint(t, "http://unused.invalid/token", &recordingTestEmitter{})
	newer := state
	newer.RefreshToken = "refresh-newer"
	client.mu.Lock()
	staleRevision := client.stateRevision
	client.advanceStateLocked(&newer)
	client.mu.Unlock()

	current, superseded, err := client.saveRefreshInFlight(staleRevision)
	if err != nil || !superseded || current != newer {
		t.Fatalf("saveRefreshInFlight = %+v, %v, %v; want the newer state, superseded", current, superseded, err)
	}
	if stored, _ := client.store.Load(); stored != state {
		t.Fatalf("stored state = %+v, want it untouched", stored)
	}
}

type countingSaveStore struct {
	memoryStore
	saves atomic.Int32
}

func (s *countingSaveStore) Save(state TokenState) error { //nolint:gocritic // hugeParam: matches the TokenPersistence interface
	s.saves.Add(1)
	return s.memoryStore.Save(state)
}

// RestoreSession on a Client that already holds the stored generation must not
// mark it: this Client saved the marker itself, and its own attempt proved the
// token was never sent. A genuine refusal then stays authoritative.
func TestRestoreOfHeldGenerationKeepsItsOwnOutcome(t *testing.T) {
	emitter := &recordingTestEmitter{}
	client, state := newGraceClientForEndpoint(t, "http://unused.invalid/token", emitter)
	setTokenEndpoint(client, "http://token.example/token", dialFailingClient(
		&net.OpError{Op: "dial", Net: "tcp", Err: syscall.ECONNREFUSED},
	))
	client.AccessToken(context.Background())
	waitForRefreshAttemptIdle(t, client)
	if stored, _ := client.store.Load(); !stored.RefreshInFlight {
		t.Fatal("stored state is not marked in flight")
	}

	if restored, err := client.RestoreSession(); err != nil || !restored {
		t.Fatalf("RestoreSession = %v, %v; want the held session", restored, err)
	}
	assertRefusalAfterFailedRefresh(t, client, emitter, &state, false)
}

// The marker belongs over this generation, or over the older state a failed
// Save left behind. A store holding no refresh token although this generation
// was saved means another Client logged out or was refused; writing the
// generation back would restore a session the user ended.
func TestInFlightMarkerDoesNotRestoreARemovedSession(t *testing.T) {
	tests := []struct {
		name       string
		stored     func(TokenState) TokenState
		saveFailed bool
		wantMarker bool
	}{
		{
			name:   "another Client logged out",
			stored: func(TokenState) TokenState { return TokenState{} },
		},
		{
			name:   "another Client was refused",
			stored: func(s TokenState) TokenState { return TokenState{IDToken: s.IDToken} },
		},
		{
			name:       "this generation's own Save failed",
			stored:     func(TokenState) TokenState { return TokenState{} },
			saveFailed: true,
			wantMarker: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			client, state := newGraceClientForEndpoint(t, "http://unused.invalid/token", &recordingTestEmitter{})
			if err := client.store.Save(tt.stored(state)); err != nil {
				t.Fatalf("seed store: %v", err)
			}
			if tt.saveFailed {
				client.mu.Lock()
				revision := client.stateRevision
				client.mu.Unlock()
				client.recordPersistenceSaveResult(revision, errors.New("store unavailable"), client.now())
			}
			var requests atomic.Int32
			setTokenEndpoint(client, tokenTestServer(t, func(w http.ResponseWriter, r *http.Request) {
				_, _ = io.Copy(io.Discard, r.Body)
				requests.Add(1)
				w.WriteHeader(http.StatusBadGateway)
			}), freshHTTPClient())

			client.AccessToken(context.Background())
			waitForRefreshAttemptIdle(t, client)

			if got := requests.Load(); got != 1 {
				t.Fatalf("token requests = %d, want 1", got)
			}
			stored, err := client.store.Load()
			if err != nil {
				t.Fatalf("Load: %v", err)
			}
			if tt.wantMarker {
				if !stored.RefreshInFlight || stored.RefreshToken != state.RefreshToken {
					t.Fatalf("stored state = %+v, want this generation marked in flight", stored)
				}
				return
			}
			if want := tt.stored(state); stored != want {
				t.Fatalf("stored state = %+v, want it untouched: %+v", stored, want)
			}
		})
	}
}

// A store that cannot be read is no evidence that another Client moved on, so
// the marker is still saved before sending.
func TestInFlightMarkerIsSavedWhenStoreCannotBeRead(t *testing.T) {
	client, state := newGraceClientForEndpoint(t, "http://unused.invalid/token", &recordingTestEmitter{})
	store := &loadFailingStore{}
	if err := store.Save(state); err != nil {
		t.Fatalf("seed store: %v", err)
	}
	client.store = store
	var requests, markedWhenSent atomic.Int32
	setTokenEndpoint(client, tokenTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		requests.Add(1)
		if stored, _ := store.memoryStore.Load(); stored.RefreshInFlight {
			markedWhenSent.Add(1)
		}
		w.WriteHeader(http.StatusBadGateway)
	}), freshHTTPClient())

	client.AccessToken(context.Background())
	waitForRefreshAttemptIdle(t, client)

	if requests.Load() != 1 || markedWhenSent.Load() != 1 {
		t.Fatalf("token requests = %d, sent with the marker stored = %d; want 1 and 1",
			requests.Load(), markedWhenSent.Load())
	}
}

type loadFailingStore struct {
	memoryStore
}

func (s *loadFailingStore) Load() (TokenState, error) {
	return TokenState{}, errors.New("store unreadable")
}

// A generation restored with the marker is already marked on disk, so its
// first refresh need not save it again.
func TestRestoredInFlightMarkerIsNotSavedAgain(t *testing.T) {
	client, state := newGraceClientForEndpoint(t, "http://unused.invalid/token", &recordingTestEmitter{})
	store := &countingSaveStore{}
	stored := state
	stored.RefreshInFlight = true
	if err := store.memoryStore.Save(stored); err != nil {
		t.Fatalf("seed store: %v", err)
	}
	client.store = store
	client.mu.Lock()
	client.state = TokenState{}
	client.mu.Unlock()
	if restored, err := client.RestoreSession(); err != nil || !restored {
		t.Fatalf("RestoreSession = %v, %v; want the stored session", restored, err)
	}
	setTokenEndpoint(client, tokenTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.WriteHeader(http.StatusBadGateway)
	}), freshHTTPClient())

	client.AccessToken(context.Background())
	waitForRefreshAttemptIdle(t, client)
	if saves := store.saves.Load(); saves != 0 {
		t.Fatalf("store saved %d times, want 0: the restored state was already marked", saves)
	}
}

// clearRefreshInFlight rewrites only a generation this Client marked, only
// while it is current, and only while the store still holds it marked; anything
// else may be another Client's newer token or a session it ended.
func TestClearRefreshInFlightTouchesOnlyItsOwnMarker(t *testing.T) {
	marked := func(held TokenState) TokenState {
		held.RefreshInFlight = true
		return held
	}
	tests := []struct {
		name      string
		notMarked bool
		replaced  bool
		// onDisk is what the store holds when the clear runs.
		onDisk    func(held TokenState) TokenState
		wantSaved bool
	}{
		{name: "marked by this Client", onDisk: marked, wantSaved: true},
		{name: "not marked by this Client", notMarked: true, onDisk: marked},
		{name: "generation replaced", replaced: true, onDisk: marked},
		{name: "another Client rotated the tokens", onDisk: func(held TokenState) TokenState {
			held.RefreshToken = "refresh-other"
			held.LastAuthAt = held.LastAuthAt.Add(time.Minute)
			held.RefreshInFlight = true
			return held
		}},
		// A coarse clock, as on Windows, can give two generations one LastAuthAt.
		{name: "another Client rotated within the same clock tick", onDisk: func(held TokenState) TokenState {
			held.RefreshToken = "refresh-other"
			held.RefreshInFlight = true
			return held
		}},
		{name: "another Client refreshed without rotation", onDisk: func(held TokenState) TokenState {
			held.AccessToken = "access-other"
			held.LastAuthAt = held.LastAuthAt.Add(time.Minute)
			held.RefreshInFlight = true
			return held
		}},
		{name: "another Client removed the session", onDisk: func(TokenState) TokenState {
			return TokenState{}
		}},
		{name: "already saved unmarked", onDisk: func(held TokenState) TokenState {
			return held
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			client, state := newGraceClientForEndpoint(t, "http://unused.invalid/token", &recordingTestEmitter{})
			store := &countingSaveStore{}
			onDisk := tt.onDisk(state)
			if err := store.memoryStore.Save(onDisk); err != nil {
				t.Fatalf("seed store: %v", err)
			}
			client.store = store
			client.mu.Lock()
			revision := client.stateRevision
			client.refreshScheduleLocked(revision).inFlightSaved = !tt.notMarked
			if tt.replaced {
				// The newer generation is marked too, so only the revision
				// tells the two apart.
				newer := state
				newer.RefreshToken = "refresh-newer"
				client.advanceStateLocked(&newer)
				client.refreshScheduleLocked(client.stateRevision).inFlightSaved = true
			}
			client.mu.Unlock()

			client.clearRefreshInFlight(revision)

			stored, _ := store.Load()
			if saved := store.saves.Load() > 0; saved != tt.wantSaved {
				t.Fatalf("store rewritten = %v, want %v (stored %+v)", saved, tt.wantSaved, stored)
			}
			want := onDisk
			if tt.wantSaved {
				want = state
			}
			if stored != want {
				t.Fatalf("stored state = %+v, want %+v", stored, want)
			}
		})
	}
}

// As for saving the marker, a store that cannot be read is no evidence that
// another Client moved on, so the marker is still cleared.
func TestClearRefreshInFlightSavesWhenStoreCannotBeRead(t *testing.T) {
	client, state := newGraceClientForEndpoint(t, "http://unused.invalid/token", &recordingTestEmitter{})
	store := &loadFailingStore{}
	onDisk := state
	onDisk.RefreshInFlight = true
	if err := store.Save(onDisk); err != nil {
		t.Fatalf("seed store: %v", err)
	}
	client.store = store
	client.mu.Lock()
	revision := client.stateRevision
	client.refreshScheduleLocked(revision).inFlightSaved = true
	client.mu.Unlock()

	client.clearRefreshInFlight(revision)

	if stored, _ := store.memoryStore.Load(); stored != state {
		t.Fatalf("stored state = %+v, want the generation unmarked %+v", stored, state)
	}
}

// A failed Save of the cleared marker leaves it on disk, so a restart would
// keep grace for a session that failed closed. The persistence retry clears it.
func TestClearRefreshInFlightRetriesAFailedSave(t *testing.T) {
	client, state := newGraceClientForEndpoint(t, "http://unused.invalid/token", &recordingTestEmitter{})
	store := &graceFailingSaveStore{}
	onDisk := state
	onDisk.RefreshInFlight = true
	if err := store.Save(onDisk); err != nil {
		t.Fatalf("seed store: %v", err)
	}
	client.store = store
	client.mu.Lock()
	revision := client.stateRevision
	client.refreshScheduleLocked(revision).inFlightSaved = true
	client.mu.Unlock()

	store.failing.Store(true)
	client.clearRefreshInFlight(revision)
	if stored, _ := store.Load(); !stored.RefreshInFlight {
		t.Fatalf("stored state = %+v, want the marker left by the failed Save", stored)
	}
	client.mu.Lock()
	pending := client.persistenceRetry
	client.mu.Unlock()
	if !pending.valid || pending.revision != revision {
		t.Fatalf("persistence retry = %+v, want one pending for revision %d", pending, revision)
	}

	store.failing.Store(false)
	action := client.nextPersistenceRetryAction(pending.retryAt)
	if !action.claimed {
		t.Fatal("persistence retry was not claimed")
	}
	client.retryPersistence(context.Background(), action)
	if stored, _ := store.Load(); stored != state {
		t.Fatalf("stored state = %+v, want the generation unmarked %+v", stored, state)
	}
}
