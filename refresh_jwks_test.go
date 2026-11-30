package pkceflow_test

import (
	"context"
	"net/http"
	"testing"
	"time"

	pkceflow "github.com/GyldendalDigital/go-pkceflow"
	"github.com/GyldendalDigital/go-pkceflow/oidctest"
)

const jwksTestRedirectURI = "http://127.0.0.1:9999/callback"

func newJWKSTestIDP(t *testing.T) *oidctest.FakeIDPServer {
	t.Helper()
	return oidctest.NewFakeIDP(t,
		oidctest.WithClientID("test-app"),
		oidctest.WithRedirectURI(jwksTestRedirectURI),
		oidctest.WithAccessTTL(5*time.Second), // inside the 30s freshness buffer, so every AccessToken refreshes
	)
}

func newJWKSTestClient(
	t *testing.T,
	idp *oidctest.FakeIDPServer,
	store *oidctest.MemoryStore,
	emitter *oidctest.RecordingEmitter,
) *pkceflow.Client {
	t.Helper()
	client, err := pkceflow.New(pkceflow.Config{
		IssuerURL:   idp.IssuerURL(),
		ClientID:    "test-app",
		GracePeriod: 30 * 24 * time.Hour,
	}, oidctest.NewFakeFlowHandler(idp, jwksTestRedirectURI),
		pkceflow.WithTokenPersistence(store),
		pkceflow.WithEventEmitter(emitter),
	)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return client
}

// assertKeptPreviousIDToken checks that a refresh committed and persisted
// rotated tokens while keeping the previously verified ID token and claims.
func assertKeptPreviousIDToken(
	t *testing.T,
	client *pkceflow.Client,
	store *oidctest.MemoryStore,
	emitter *oidctest.RecordingEmitter,
	before *pkceflow.TokenState,
) {
	t.Helper()
	after, err := store.Load()
	if err != nil {
		t.Fatalf("load after refresh: %v", err)
	}
	if after.AccessToken == before.AccessToken || after.RefreshToken == before.RefreshToken {
		t.Fatal("rotated access and refresh tokens were not persisted")
	}
	if after.IDToken != before.IDToken {
		t.Fatal("unverified refreshed ID token replaced the previous one")
	}
	claims, err := client.Claims()
	if err != nil {
		t.Fatalf("Claims: %v", err)
	}
	if claims.Subject == "" {
		t.Fatal("Claims lost the subject")
	}
	if !emitter.HasEvent(pkceflow.EventTokenRefreshed) {
		t.Fatal("EventTokenRefreshed not emitted")
	}
	if emitter.HasEvent(pkceflow.EventSessionExpired) {
		t.Fatal("EventSessionExpired emitted although nothing was wrong with the token")
	}
}

// The provider rotates its signing keys, so the refreshed ID token carries a kid
// the client has not cached, and the key endpoint is down when the client goes
// to fetch it. The refresh must still commit the rotated tokens; the ID token
// that could not be verified is dropped, and the next refresh verifies normally.
func TestRefresh_KeepsSessionWhenSigningKeysCannotBeFetched(t *testing.T) {
	idp := newJWKSTestIDP(t)
	store := &oidctest.MemoryStore{}
	emitter := &oidctest.RecordingEmitter{}
	client := newJWKSTestClient(t, idp, store, emitter)

	ctx := context.Background()
	if err := client.Init(ctx); err != nil {
		t.Fatalf("Init: %v", err)
	}
	if err := client.Login(ctx); err != nil {
		t.Fatalf("Login: %v", err)
	}
	before, err := store.Load()
	if err != nil {
		t.Fatalf("load before refresh: %v", err)
	}

	idp.RotateKey(t, "rotated-key")
	idp.SetJWKSError(http.StatusServiceUnavailable)
	emitter.Reset()

	if got := client.AccessToken(ctx); got == "" {
		t.Fatal("AccessToken empty after a refresh whose signing keys could not be fetched")
	}
	assertKeptPreviousIDToken(t, client, store, emitter, &before)

	idp.ClearJWKSError()
	if got := client.AccessToken(ctx); got == "" {
		t.Fatal("AccessToken empty once the key endpoint recovered")
	}
	recovered, err := store.Load()
	if err != nil {
		t.Fatalf("load after recovery: %v", err)
	}
	if recovered.IDToken == before.IDToken {
		t.Fatal("refresh after the key endpoint recovered did not adopt its verified ID token")
	}
}

// After a restart the key cache is empty and RestoreSession verifies nothing,
// so the first refresh is what fetches the provider's keys. A failure then must
// not end the session.
func TestRefresh_KeepsSessionWhenSigningKeysCannotBeFetchedAfterRestart(t *testing.T) {
	idp := newJWKSTestIDP(t)
	store := &oidctest.MemoryStore{}

	ctx := context.Background()
	first := newJWKSTestClient(t, idp, store, &oidctest.RecordingEmitter{})
	if err := first.Init(ctx); err != nil {
		t.Fatalf("Init: %v", err)
	}
	if err := first.Login(ctx); err != nil {
		t.Fatalf("Login: %v", err)
	}
	before, err := store.Load()
	if err != nil {
		t.Fatalf("load before restart: %v", err)
	}

	emitter := &oidctest.RecordingEmitter{}
	restarted := newJWKSTestClient(t, idp, store, emitter)
	if restored, err := restarted.RestoreSession(); err != nil || !restored {
		t.Fatalf("RestoreSession = %v, %v; want restored", restored, err)
	}
	if err := restarted.Init(ctx); err != nil {
		t.Fatalf("Init after restart: %v", err)
	}
	idp.SetJWKSError(http.StatusServiceUnavailable)
	emitter.Reset()

	if got := restarted.AccessToken(ctx); got == "" {
		t.Fatal("AccessToken empty after a refresh whose signing keys could not be fetched")
	}
	assertKeptPreviousIDToken(t, restarted, store, emitter, &before)
}
