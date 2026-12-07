package pkceflow_test

import (
	"context"
	"net/http"
	"testing"
	"time"

	pkceflow "github.com/GyldendalDigital/go-pkceflow"
	"github.com/GyldendalDigital/go-pkceflow/oidctest"
)

// refusalOutcome is what a refused refresh did to the session.
type refusalOutcome uint8

const (
	// parked: grace continues in memory, the store keeps what it held, and
	// nothing is emitted until grace ends.
	parked refusalOutcome = iota
	// needsLogin: grace continues on its existing clock, the needs-login
	// state is persisted, and EventReauthRequired is emitted.
	needsLogin
	// ended: a refused session is persisted and EventSessionExpired emitted.
	ended
	// needsLoginInMemory: as needsLogin, but the store is left as it was,
	// because another app sharing it ended the session there.
	needsLoginInMemory
)

// refusalScene is the state a row leaves just before and after the refusal.
type refusalScene struct {
	client *pkceflow.Client
	store  pkceflow.TokenPersistence
	// onDisk is what the store held just before the refusal. In the rows that
	// can end in a needs-login session it is also what the client held.
	onDisk pkceflow.TokenState
}

const refusalTestGrace = 30 * 24 * time.Hour

// Every refusal row, under both policies. RefusalEndsSession is today's
// behaviour; RefusalKeepsGrace turns every refusal that would end the session
// while grace remains into a needs-login session, and leaves the superseded
// and client-registration rows alone.
func TestRefreshRefusalPolicy(t *testing.T) {
	tests := []struct {
		name  string
		grace time.Duration
		// refuse logs in and arranges for the next refresh to be refused,
		// then triggers it.
		refuse   func(t *testing.T, idp *oidctest.FakeIDPServer, newClient refusalClientFunc) refusalScene
		endsWant refusalOutcome
		keepWant refusalOutcome
	}{
		{
			name:     "refusal",
			refuse:   refuseAfterLogin(nil),
			endsWant: ended,
			keepWant: needsLogin,
		},
		{
			name:     "refusal with no grace configured",
			grace:    -1,
			refuse:   refuseAfterLogin(nil),
			endsWant: ended,
			keepWant: ended,
		},
		{
			name: "refusal after a lost response spent the token",
			refuse: func(t *testing.T, idp *oidctest.FakeIDPServer, newClient refusalClientFunc) refusalScene {
				t.Helper()
				store := &oidctest.MemoryStore{}
				client := newClient(store)
				loginForRefusal(t, client)
				// The provider rotates the token and the 502 loses the answer.
				idp.LoseNextRefreshResponse(oidctest.ResponseLossBadGateway)
				client.AccessToken(context.Background())
				return triggerRefusal(t, client, store)
			},
			endsWant: parked,
			keepWant: needsLogin,
		},
		{
			name: "refusal after a restart lost the refreshed state",
			refuse: func(t *testing.T, idp *oidctest.FakeIDPServer, newClient refusalClientFunc) refusalScene {
				t.Helper()
				firstStore := &commitFailingStore{}
				first := newClient(firstStore)
				loginForRefusal(t, first)
				// The provider rotates the token, but the new one is never saved.
				firstStore.failCommits.Store(true)
				first.AccessToken(context.Background())
				onDisk, err := firstStore.Load()
				if err != nil || !onDisk.RefreshInFlight {
					t.Fatalf("first app's store = %+v, %v; want the old state marked in flight", onDisk, err)
				}

				store := &oidctest.MemoryStore{}
				if err := store.Save(onDisk); err != nil {
					t.Fatalf("seed the restarted app's store: %v", err)
				}
				restarted := newClient(store)
				if restored, err := restarted.RestoreSession(); err != nil || !restored {
					t.Fatalf("RestoreSession = %v, %v; want the stored session", restored, err)
				}
				return triggerRefusal(t, restarted, store)
			},
			endsWant: parked,
			keepWant: needsLogin,
		},
		{
			name: "refusal of a token another app replaced",
			refuse: refuseAfterLogin(func(t *testing.T, store pkceflow.TokenPersistence, held pkceflow.TokenState) {
				t.Helper()
				newer := held
				newer.RefreshToken = "refresh-from-another-app"
				newer.LastAuthAt = held.LastAuthAt.Add(time.Second)
				if err := store.Save(newer); err != nil {
					t.Fatalf("save the other app's state: %v", err)
				}
			}),
			endsWant: parked,
			keepWant: parked,
		},
		{
			name: "refusal after another app logged out",
			refuse: refuseAfterLogin(func(t *testing.T, store pkceflow.TokenPersistence, _ pkceflow.TokenState) {
				t.Helper()
				if err := store.Delete(); err != nil {
					t.Fatalf("delete the stored session: %v", err)
				}
			}),
			// Writing a refused session over an empty store restores nothing
			// usable; writing a needs-login one would.
			endsWant: ended,
			keepWant: needsLoginInMemory,
		},
	}
	for _, tt := range tests {
		for _, policy := range []pkceflow.RefreshRefusalPolicy{pkceflow.RefusalEndsSession, pkceflow.RefusalKeepsGrace} {
			want := tt.endsWant
			if policy == pkceflow.RefusalKeepsGrace {
				want = tt.keepWant
			}
			t.Run(tt.name+"/"+policy.String(), func(t *testing.T) {
				grace := refusalTestGrace
				if tt.grace < 0 {
					grace = 0
				}
				idp := newRefusalTestIDP(t)
				emitter := &oidctest.RecordingEmitter{}
				newClient := func(store pkceflow.TokenPersistence) *pkceflow.Client {
					return newRefusalTestClient(t, idp, store, emitter, policy, grace)
				}
				scene := tt.refuse(t, idp, newClient)
				checkRefusalOutcome(t, idp, emitter, &scene, want, grace)
			})
		}
	}
}

// A refused client registration is not a refusal of the token, under either
// policy: grace continues and NeedsLogin stays false.
func TestRefreshRefusalPolicyLeavesClientRefusalAlone(t *testing.T) {
	for _, policy := range []pkceflow.RefreshRefusalPolicy{pkceflow.RefusalEndsSession, pkceflow.RefusalKeepsGrace} {
		t.Run(policy.String(), func(t *testing.T) {
			idp := newRefusalTestIDP(t)
			emitter := &oidctest.RecordingEmitter{}
			store := &oidctest.MemoryStore{}
			client := newRefusalTestClient(t, idp, store, emitter, policy, refusalTestGrace)
			loginForRefusal(t, client)
			idp.GrantErrors.Set("refresh_token", "invalid_client")
			emitter.Reset()
			idp.Recorder.Reset()

			client.AccessToken(context.Background())
			client.AccessToken(context.Background())

			if got := len(idp.Recorder.RecordsFor("/token")); got != 1 {
				t.Fatalf("token requests = %d, want 1: the refused registration is not retried", got)
			}
			if events := emitter.Events(); len(events) != 0 {
				t.Fatalf("events = %+v, want none before grace ends", events)
			}
			status := client.AuthStatus()
			if !status.CanUseApp || !status.GraceMode || status.NeedsLogin {
				t.Fatalf("AuthStatus = %+v, want grace without NeedsLogin", status)
			}
		})
	}
}

// A sign-in replaces the needs-login session with a renewable one.
func TestRefusalKeepsGraceLoginClearsNeedsLogin(t *testing.T) {
	idp := newRefusalTestIDP(t)
	store := &oidctest.MemoryStore{}
	client := newRefusalTestClient(t, idp, store, nil, pkceflow.RefusalKeepsGrace, refusalTestGrace)
	loginForRefusal(t, client)
	idp.GrantErrors.Set("refresh_token", "invalid_grant")
	client.AccessToken(context.Background())
	if status := client.AuthStatus(); !status.NeedsLogin {
		t.Fatalf("AuthStatus after the refusal = %+v, want NeedsLogin", status)
	}

	idp.GrantErrors.ClearAll()
	loginForRefusal(t, client)
	if status := client.AuthStatus(); status.NeedsLogin || !status.CanUseApp {
		t.Fatalf("AuthStatus after Login = %+v, want a usable session without NeedsLogin", status)
	}
	stored, err := store.Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if stored.NeedsLogin || stored.RefreshToken == "" {
		t.Fatalf("stored state = %+v, want a renewable session", stored)
	}
	idp.Recorder.Reset()
	if got := client.AccessToken(context.Background()); got == "" {
		t.Fatal("AccessToken after Login is empty")
	}
	if got := len(idp.Recorder.RecordsFor("/token")); got != 1 {
		t.Fatalf("token requests = %d, want the session to refresh again", got)
	}
}

// When grace runs out, a needs-login session ends with EventSessionExpired:
// once, from the persisted state, without Init, and not again on the next
// launch.
func TestRefusalKeepsGraceEndsSessionOnceWhenGraceRunsOutAfterRestart(t *testing.T) {
	idp := newRefusalTestIDP(t)
	store := &oidctest.MemoryStore{}
	lastAuth := time.Now().Add(-refusalTestGrace - time.Hour).Round(0)
	if err := store.Save(pkceflow.TokenState{
		AccessToken: "access-expired",
		IDToken:     "id-token",
		ExpiresAt:   lastAuth.Add(time.Hour),
		LastAuthAt:  lastAuth,
		NeedsLogin:  true,
	}); err != nil {
		t.Fatalf("seed store: %v", err)
	}

	launch := func() (*pkceflow.Client, *oidctest.RecordingEmitter) {
		t.Helper()
		emitter := &oidctest.RecordingEmitter{}
		client, err := pkceflow.New(pkceflow.Config{
			IssuerURL:      idp.IssuerURL(),
			ClientID:       "test-app",
			GracePeriod:    refusalTestGrace,
			RefreshRefusal: pkceflow.RefusalKeepsGrace,
		}, oidctest.NewFakeFlowHandler(idp, jwksTestRedirectURI),
			pkceflow.WithTokenPersistence(store),
			pkceflow.WithEventEmitter(emitter),
		)
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		if restored, err := client.RestoreSession(); err != nil || !restored {
			t.Fatalf("RestoreSession = %v, %v; want the stored session", restored, err)
		}
		return client, emitter
	}

	client, emitter := launch()
	if status := client.AuthStatus(); status != (pkceflow.AuthStatusResult{}) {
		t.Fatalf("AuthStatus after grace ran out = %+v, want the zero result", status)
	}
	ctx, cancel := context.WithCancel(context.Background())
	client.StartRefreshLoop(ctx)
	if !emitter.WaitForEvent(pkceflow.EventSessionExpired, 2*time.Second) {
		t.Fatal("EventSessionExpired not emitted when grace had run out")
	}
	cancel()
	client.StopRefreshLoop()
	stored, err := store.Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if stored != (pkceflow.TokenState{IDToken: "id-token"}) {
		t.Fatalf("stored state = %+v, want the refused session", stored)
	}

	client, emitter = launch()
	ctx, cancel = context.WithCancel(context.Background())
	defer cancel()
	client.StartRefreshLoop(ctx)
	defer client.StopRefreshLoop()
	if emitter.WaitForEvent(pkceflow.EventSessionExpired, 200*time.Millisecond) {
		t.Fatal("EventSessionExpired emitted again on the next launch")
	}
	if got := len(idp.Recorder.RecordsFor("/token")); got != 0 {
		t.Fatalf("token requests = %d, want none", got)
	}
}

type refusalClientFunc func(store pkceflow.TokenPersistence) *pkceflow.Client

func newRefusalTestIDP(t *testing.T) *oidctest.FakeIDPServer {
	t.Helper()
	return oidctest.NewFakeIDP(t,
		oidctest.WithClientID("test-app"),
		oidctest.WithRedirectURI(jwksTestRedirectURI),
		oidctest.WithAccessTTL(5*time.Second), // inside the 30s freshness buffer, so every AccessToken refreshes
	)
}

func newRefusalTestClient(
	t *testing.T,
	idp *oidctest.FakeIDPServer,
	store pkceflow.TokenPersistence,
	emitter pkceflow.EventEmitter,
	policy pkceflow.RefreshRefusalPolicy,
	grace time.Duration,
) *pkceflow.Client {
	t.Helper()
	if emitter == nil {
		emitter = &oidctest.RecordingEmitter{}
	}
	client, err := pkceflow.New(pkceflow.Config{
		IssuerURL:      idp.IssuerURL(),
		ClientID:       "test-app",
		GracePeriod:    grace,
		RefreshRefusal: policy,
	}, oidctest.NewFakeFlowHandler(idp, jwksTestRedirectURI),
		pkceflow.WithTokenPersistence(store),
		pkceflow.WithEventEmitter(emitter),
		pkceflow.WithHTTPClient(&http.Client{}),
	)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := client.Init(context.Background()); err != nil {
		t.Fatalf("Init: %v", err)
	}
	return client
}

func loginForRefusal(t *testing.T, client *pkceflow.Client) {
	t.Helper()
	if err := client.Login(context.Background()); err != nil {
		t.Fatalf("Login: %v", err)
	}
}

// refuseAfterLogin logs in, lets before change the store as another app would,
// and has the provider refuse the next refresh.
func refuseAfterLogin(
	before func(t *testing.T, store pkceflow.TokenPersistence, held pkceflow.TokenState),
) func(*testing.T, *oidctest.FakeIDPServer, refusalClientFunc) refusalScene {
	return func(t *testing.T, idp *oidctest.FakeIDPServer, newClient refusalClientFunc) refusalScene {
		t.Helper()
		store := &oidctest.MemoryStore{}
		client := newClient(store)
		loginForRefusal(t, client)
		if before != nil {
			held, err := store.Load()
			if err != nil {
				t.Fatalf("Load: %v", err)
			}
			before(t, store, held)
		}
		idp.GrantErrors.SetWithDescription("refresh_token", "invalid_grant", "refresh token expired")
		return triggerRefusal(t, client, store)
	}
}

// triggerRefusal records the scene and makes the client present its refresh
// token, which the provider refuses.
func triggerRefusal(t *testing.T, client *pkceflow.Client, store pkceflow.TokenPersistence) refusalScene {
	t.Helper()
	scene := refusalScene{client: client, store: store}
	var err error
	if scene.onDisk, err = store.Load(); err != nil {
		t.Fatalf("Load before the refusal: %v", err)
	}
	client.AccessToken(context.Background())
	return scene
}

func checkRefusalOutcome(
	t *testing.T,
	idp *oidctest.FakeIDPServer,
	emitter *oidctest.RecordingEmitter,
	scene *refusalScene,
	want refusalOutcome,
	grace time.Duration,
) {
	t.Helper()
	ctx := context.Background()
	client := scene.client

	wantNeedsLogin := want == needsLogin || want == needsLoginInMemory
	reauth := emitter.HasEvent(pkceflow.EventReauthRequired)
	expired := emitter.HasEvent(pkceflow.EventSessionExpired)
	if reauth != wantNeedsLogin || expired != (want == ended) {
		t.Fatalf("events = %+v; want reauth-required %v, session-expired %v",
			emitter.Events(), wantNeedsLogin, want == ended)
	}

	after, err := scene.store.Load()
	if err != nil {
		t.Fatalf("Load after the refusal: %v", err)
	}
	switch want {
	case parked, needsLoginInMemory:
		if after.RefreshToken != scene.onDisk.RefreshToken ||
			!after.LastAuthAt.Equal(scene.onDisk.LastAuthAt) || after.NeedsLogin {
			t.Fatalf("stored state = %+v, want what the store held before the refusal, %+v", after, scene.onDisk)
		}
	case needsLogin:
		wantStored := pkceflow.TokenState{
			AccessToken: scene.onDisk.AccessToken,
			IDToken:     scene.onDisk.IDToken,
			ExpiresAt:   scene.onDisk.ExpiresAt,
			LastAuthAt:  scene.onDisk.LastAuthAt,
			NeedsLogin:  true,
		}
		if !sameTokenState(&after, &wantStored) {
			t.Fatalf("stored state = %+v, want the needs-login session %+v", after, wantStored)
		}
	case ended:
		if after.RefreshToken != "" || !after.LastAuthAt.IsZero() || after.NeedsLogin || after.IDToken == "" {
			t.Fatalf("stored state = %+v, want the refused session", after)
		}
	}

	checkStatus := func(when string, status pkceflow.AuthStatusResult) {
		t.Helper()
		switch {
		case want == ended:
			if status != (pkceflow.AuthStatusResult{}) {
				t.Fatalf("AuthStatus %s = %+v, want the zero result", when, status)
			}
		case grace == 0:
			t.Fatalf("row %s keeps a session without grace", when)
		default:
			// Access tokens live 5s, inside the 30s freshness buffer.
			if status.Valid || !status.GraceMode || !status.CanUseApp || status.NeedsLogin != wantNeedsLogin {
				t.Fatalf("AuthStatus %s = %+v, want grace with NeedsLogin %v", when, status, wantNeedsLogin)
			}
		}
	}
	checkStatus("after the refusal", client.AuthStatus())

	// The refused token is not presented again.
	idp.Recorder.Reset()
	token := client.AccessToken(ctx)
	if got := len(idp.Recorder.RecordsFor("/token")); got != 0 {
		t.Fatalf("token requests = %d after the refusal, want none", got)
	}
	if want != parked && token != "" {
		t.Fatalf("AccessToken = %q, want none: the access token has expired", token)
	}

	if want == parked || want == needsLoginInMemory {
		// Decided in memory only; what a restart does with the stored state
		// is the store's business.
		return
	}
	restartedStore := &oidctest.MemoryStore{}
	if err := restartedStore.Save(after); err != nil {
		t.Fatalf("seed the restarted app's store: %v", err)
	}
	policy := pkceflow.RefusalEndsSession
	if want == needsLogin {
		policy = pkceflow.RefusalKeepsGrace
	}
	restartEmitter := &oidctest.RecordingEmitter{}
	restarted := newRefusalTestClient(t, idp, restartedStore, restartEmitter, policy, grace)
	if _, err := restarted.RestoreSession(); err != nil {
		t.Fatalf("RestoreSession: %v", err)
	}
	checkStatus("after a restart", restarted.AuthStatus())
	if got := restarted.AccessToken(ctx); got != "" {
		t.Fatalf("AccessToken after a restart = %q, want none", got)
	}
	if got := len(idp.Recorder.RecordsFor("/token")); got != 0 {
		t.Fatalf("token requests after a restart = %d, want none", got)
	}
	if events := restartEmitter.Events(); len(events) != 0 {
		t.Fatalf("events after a restart = %+v, want none", events)
	}
}

func sameTokenState(a, b *pkceflow.TokenState) bool {
	return a.AccessToken == b.AccessToken &&
		a.RefreshToken == b.RefreshToken &&
		a.IDToken == b.IDToken &&
		a.ExpiresAt.Equal(b.ExpiresAt) &&
		a.LastAuthAt.Equal(b.LastAuthAt) &&
		a.RefreshInFlight == b.RefreshInFlight &&
		a.NeedsLogin == b.NeedsLogin
}
